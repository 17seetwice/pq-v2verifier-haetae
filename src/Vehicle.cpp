// Copyright (c) 2022. Geoff Twardokus
// Reuse permitted under the MIT License as specified in the LICENSE file within this project.
// Modified to add Partially Hybrid support

#include <sys/socket.h>
#include <netinet/in.h>
#include <cstring>
#include <unistd.h>
#include <iostream>
#include <chrono>
#include <openssl/err.h>
#include "Vehicle.h"
#include <openssl/pem.h>
#include <thread>
#include <sstream>
#include <fstream>
#include <iomanip>
#include <atomic>
#include <mutex>

std::string Vehicle::get_hostname() {
   return hostname;
}

// Performance metrics tracking
struct PerformanceMetrics {
    std::atomic<int> total_messages_sent{0};
    std::atomic<int> total_messages_received{0};
    std::atomic<int> total_messages_verified{0};
    std::atomic<int> total_messages_failed{0};
    std::ofstream csv_file;
    std::mutex csv_mutex;
};

static PerformanceMetrics metrics;

// Constructor implementation
Vehicle::Vehicle(std::string hostname, int number) {
    this->hostname = hostname; // hostname 초기화 추가
    this->number = number;
    
    // 포인터 명시적 초기화
    private_falcon_key = nullptr;
    cert_private_falcon_key = nullptr;
    
    // Initialize CSV file for this vehicle
    if (!metrics.csv_file.is_open()) {
        std::string csv_filename = "performance_metrics_" + std::to_string(number) + ".csv";
        metrics.csv_file.open(csv_filename, std::ios::out | std::ios::app);
        if (metrics.csv_file.is_open()) {
            // Write header if file is empty
            metrics.csv_file.seekp(0, std::ios::end);
            if (metrics.csv_file.tellp() == 0) {
                metrics.csv_file << "Timestamp,Vehicle_ID,Message_ID,Operation,Wait_Time_ms,Verify_Time_ms,Total_Time_ms,Valid,ECDSA_Cert_Valid,Falcon_Cert_Valid,BSM_Sig_Valid,Time_Check_Valid,FLR\n";
            }
            std::cout << "CSV logging initialized: " << csv_filename << std::endl;
        }
    }
    
    // Load ECDSA keys
    Vehicle::load_key(number, false, private_ec_key);
    Vehicle::load_key(number, true, cert_private_ec_key);
    
    // Load Falcon keys with error handling
    try {
        Vehicle::load_falcon_private_key(number, false, private_falcon_key);
        Vehicle::load_falcon_private_key(number, true, cert_private_falcon_key);
        initialize_hybrid_certificate();
        std::cout << "Hybrid mode initialized successfully" << std::endl;
    } catch (...) {
     std::cout << "Warning: Hybrid mode initialization failed, using ECDSA only" << std::endl;
    // Reset unique_ptr if allocated
    private_falcon_key.reset();
    cert_private_falcon_key.reset();
    }
    
    Vehicle::load_trace(number);
}

// Destructor implementation
Vehicle::~Vehicle() {
    // Close CSV file if open
    if (metrics.csv_file.is_open()) {
        // Write final summary
        metrics.csv_file << "\n# Summary\n";
        metrics.csv_file << "# Total Messages Sent: " << metrics.total_messages_sent << "\n";
        metrics.csv_file << "# Total Messages Received: " << metrics.total_messages_received << "\n";
        metrics.csv_file << "# Total Messages Verified: " << metrics.total_messages_verified << "\n";
        metrics.csv_file << "# Total Messages Failed: " << metrics.total_messages_failed << "\n";
        double final_flr = metrics.total_messages_sent > 0 ? 
            1.0 - ((double)metrics.total_messages_received / (double)metrics.total_messages_sent) : 0.0;
        metrics.csv_file << "# Final Frame Loss Ratio: " << std::fixed << std::setprecision(4) << final_flr << "\n";
        metrics.csv_file.close();
    }
}

// ========== ORIGINAL ECDSA FUNCTIONS (UNCHANGED) ==========

void Vehicle::transmit(int num_msgs, bool test) {

    // create socket and send data
    int sockfd;
    struct sockaddr_in servaddr;

    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("socket creation failed");
        exit(EXIT_FAILURE);
    }

    memset(&servaddr, 0, sizeof(servaddr));

    servaddr.sin_family = AF_INET;
    if(test)
        servaddr.sin_port = htons(6666);
    else
        servaddr.sin_port = htons(52001);
    servaddr.sin_addr.s_addr = INADDR_ANY;

    int n, len;

    for(int i =0; i < num_msgs; i++) {
        // Start timing for wait time (message generation)
        auto start_wait = std::chrono::high_resolution_clock::now();
        
        ecdsa_spdu next_spdu;
        generate_ecdsa_spdu(next_spdu, i);
        
        // End timing for wait time
        auto end_wait = std::chrono::high_resolution_clock::now();
        auto wait_time = std::chrono::duration_cast<std::chrono::microseconds>(end_wait - start_wait).count() / 1000.0;
        
        sendto(sockfd, (struct ecdsa_spdu *) &next_spdu, sizeof(next_spdu), MSG_CONFIRM,
               (const struct sockaddr *) &servaddr, sizeof(servaddr));
        
        metrics.total_messages_sent++;
        
        // Log to CSV
        {
            std::lock_guard<std::mutex> lock(metrics.csv_mutex);
            if (metrics.csv_file.is_open()) {
                auto now = std::chrono::system_clock::now();
                auto now_time_t = std::chrono::system_clock::to_time_t(now);
                metrics.csv_file << std::put_time(std::localtime(&now_time_t), "%Y-%m-%d %H:%M:%S") << ","
                                << (int)this->number << ","
                                << i << ","
                                << "SEND_ECDSA" << ","
                                << std::fixed << std::setprecision(3) << wait_time << ","
                                << "0" << ","  // No verify time for send
                                << wait_time << ","
                                << "N/A" << ","  // Valid
                                << "N/A" << ","  // ECDSA cert
                                << "N/A" << ","  // Falcon cert
                                << "N/A" << ","  // BSM sig
                                << "N/A" << ","  // Time check
                                << "0" << "\n";  // FLR will be calculated later
                metrics.csv_file.flush();
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(100));

    }

    close(sockfd);

}

void Vehicle::receive(int num_msgs, bool test, bool tkgui, bool webgui) {

    int sockfd;
    struct sockaddr_in servaddr, cliaddr;

    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("socket creation failed");
        exit(EXIT_FAILURE);
    }

    memset(&servaddr, 0, sizeof(servaddr));
    memset(&cliaddr, 0, sizeof(cliaddr));

    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = INADDR_ANY;

    uint16_t port = test ? 6666 : 4444;
    servaddr.sin_port = htons(port);

    if(bind(sockfd, (const struct sockaddr *)&servaddr, sizeof(servaddr)) < 0) {
        perror("Socket bind failed");
        exit(EXIT_FAILURE);
    }

    /***********************************/
    // gui socket
    int sockfd2;
    struct sockaddr_in servaddr2;

    if ((sockfd2 = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("socket creation failed");
        exit(EXIT_FAILURE);
    }

    memset(&servaddr2, 0, sizeof(servaddr2));

    servaddr2.sin_family = AF_INET;

    int gui_port = -1;
    if(tkgui)
        gui_port = 9999;
    else
        gui_port = 8888;

    servaddr2.sin_port = htons(gui_port);
    servaddr2.sin_addr.s_addr = INADDR_ANY;

    int n2, len2;
    /***********************************/


    unsigned int len;
    len = sizeof(cliaddr);

    ecdsa_spdu incoming_spdu;

    // this is to prevent a truly infinite loop
    int received_message_counter = 0;

    // for getting times when BSMs are received (security check for replay attacks)
    using timestamp = std::chrono::time_point<std::chrono::system_clock, std::chrono::microseconds>;

    while (received_message_counter < num_msgs) {
        // Start timing for receive
        auto start_receive = std::chrono::high_resolution_clock::now();

        if(test) {

            recvfrom(sockfd, (struct ecdsa_spdu *) &incoming_spdu, sizeof(ecdsa_spdu), 0, (struct sockaddr *) &cliaddr,
                     (socklen_t *) &len);
        }
        else {
            // with DSRC headers (when data is from SDR), we have an extra 57 bytes (304 + 57 = 361)
            uint8_t buffer[361];
            recvfrom(sockfd,  &buffer, 361, 0, (struct sockaddr *) &cliaddr,
                     (socklen_t *) &len);

            uint8_t spdu_buffer[sizeof(incoming_spdu)];
            for(int i = 360, j = sizeof(incoming_spdu) - 1; i > 57; i--, j--) {
                spdu_buffer[j] = buffer[i];
            }

            memcpy(&incoming_spdu, spdu_buffer, sizeof(incoming_spdu));

        }

        timestamp received_time = std::chrono::time_point_cast<std::chrono::microseconds>(std::chrono::system_clock::now());
        metrics.total_messages_received++;

        std::cout << incoming_spdu.vehicle_id << std::endl;
        int vehicle_id_number = incoming_spdu.vehicle_id;

        // Start timing for verification
        auto start_verify = std::chrono::high_resolution_clock::now();
        bool valid_spdu = verify_message_ecdsa(incoming_spdu, received_time, vehicle_id_number);
        auto end_verify = std::chrono::high_resolution_clock::now();
        
        // Calculate timing metrics
        auto verify_time = std::chrono::duration_cast<std::chrono::microseconds>(end_verify - start_verify).count() / 1000.0;
        auto total_time = std::chrono::duration_cast<std::chrono::microseconds>(end_verify - start_receive).count() / 1000.0;
        
        if (valid_spdu) {
            metrics.total_messages_verified++;
        } else {
            metrics.total_messages_failed++;
        }

        // forward to GUI if applicable
        if(tkgui || webgui) {
            std::cout << "Heading:\t" << incoming_spdu.data.signedData.tbsData.message.heading << std::endl;
            packed_bsm_for_gui data_for_gui = {incoming_spdu.data.signedData.tbsData.message.latitude,
                                               incoming_spdu.data.signedData.tbsData.message.longitude,
                                               incoming_spdu.data.signedData.tbsData.message.elevation,
                                               incoming_spdu.data.signedData.tbsData.message.speed,
                                               incoming_spdu.data.signedData.tbsData.message.heading,
                                               valid_spdu,
                                               true,
                                               7,
                                               (float) vehicle_id_number};
            sendto(sockfd2, (struct packed_bsm_for_gui *) &data_for_gui, sizeof(data_for_gui),
                    MSG_CONFIRM, (const struct sockaddr *) &servaddr2, sizeof(servaddr2));
        }
        // Calculate FLR
        double flr = 0.0;
        if (metrics.total_messages_sent > 0) {
            flr = 1.0 - ((double)metrics.total_messages_received / (double)metrics.total_messages_sent);
        }
        
        // Log to CSV
        {
            std::lock_guard<std::mutex> lock(metrics.csv_mutex);
            if (metrics.csv_file.is_open()) {
                auto now = std::chrono::system_clock::now();
                auto now_time_t = std::chrono::system_clock::to_time_t(now);
                metrics.csv_file << std::put_time(std::localtime(&now_time_t), "%Y-%m-%d %H:%M:%S") << ","
                                << vehicle_id_number << ","
                                << received_message_counter << ","
                                << "RECEIVE_ECDSA" << ","
                                << "0" << ","  // No wait time for receive
                                << std::fixed << std::setprecision(3) << verify_time << ","
                                << total_time << ","
                                << (valid_spdu ? "TRUE" : "FALSE") << ","
                                << "N/A" << ","  // ECDSA cert
                                << "N/A" << ","  // Falcon cert (N/A for ECDSA)
                                << "N/A" << ","  // BSM sig
                                << "N/A" << ","  // Time check
                                << std::fixed << std::setprecision(4) << flr << "\n";
                metrics.csv_file.flush();
            }
        }
        
        // print results
        for(int i = 0; i < 80; i++) std::cout << "-"; std::cout << std::endl;
        print_spdu(incoming_spdu, valid_spdu);
        print_bsm(incoming_spdu);
        std::cout << "Performance Metrics:" << std::endl;
        std::cout << "\tVerification Time: " << std::fixed << std::setprecision(3) << verify_time << " ms" << std::endl;
        std::cout << "\tTotal Processing Time: " << std::fixed << std::setprecision(3) << total_time << " ms" << std::endl;
        std::cout << "\tFrame Loss Ratio: " << std::fixed << std::setprecision(4) << flr 
                  << " (Sent: " << metrics.total_messages_sent 
                  << ", Received: " << metrics.total_messages_received << ")" << std::endl;
        received_message_counter++;

    }
    close(sockfd2);
    exit(0);

}

void Vehicle::generate_ecdsa_spdu(Vehicle::ecdsa_spdu &spdu, int timestep) {
    spdu.vehicle_id = this->number;

    // BSM
    spdu.data.signedData.tbsData.message = generate_bsm(timestep);

    // timestamp
    using timestamp = std::chrono::time_point<std::chrono::system_clock, std::chrono::microseconds>;
    timestamp ts = std::chrono::time_point_cast<std::chrono::microseconds>(std::chrono::system_clock::now());
    spdu.data.signedData.tbsData.headerInfo.timestamp = ts;

    spdu.data.signedData.cert = vehicle_certificate_ecdsa;

    // sign the certificate
    unsigned char certificate_digest[SHA256_DIGEST_LENGTH];
    sha256sum(&spdu.data.signedData.cert,sizeof(spdu.data.signedData.cert), certificate_digest);
    ecdsa_sign(certificate_digest, cert_private_ec_key, &certificate_buffer_length, certificate_signature);

    // copy the certificate signature buffer and certificate signature into the SPDU
    spdu.certificate_signature_buffer_length = certificate_buffer_length;
    for(int i = 0; i < certificate_buffer_length; i++) {
        spdu.data.certificate_signature[i] = certificate_signature[i];
    }

    sign_message_ecdsa(spdu);

}

bsm Vehicle::generate_bsm(int timestep) {
    float latitude = this->timestep[timestep][0];
    float longitude = this->timestep[timestep][1];
    float elevation = this->timestep[timestep][2];
    float speed = 0;
    float heading = 0;
    if(timestep != 0) {
        speed = calculate_speed_kph(this->timestep[timestep - 1][0],
                                    latitude,
                                    this->timestep[timestep - 1][1],
                                    longitude,
                                    100);

        heading = calculate_heading(this->timestep[timestep - 1][0],
                                    latitude,
                                    this->timestep[timestep - 1][1],
                                    longitude);
    }
    std::cout << "Calculated heading:\t" << heading << std::endl;
    bsm new_bsm = {latitude, longitude, elevation, speed, heading};
    return new_bsm;
}

void Vehicle::print_bsm(Vehicle::ecdsa_spdu &spdu) {

    std::cout << "BSM received!" << std::endl;
    std::cout << "\tLocation:\t";
    std::cout << spdu.data.signedData.tbsData.message.latitude;
    std::cout << ", ";
    std::cout << spdu.data.signedData.tbsData.message.longitude;
    std::cout <<", ";
    std::cout << spdu.data.signedData.tbsData.message.elevation;
    std::cout << std::endl;
    std::cout << "\tSpeed:\t\t" << spdu.data.signedData.tbsData.message.speed << std::endl;
    std::cout << "\tHeading:\t" << spdu.data.signedData.tbsData.message.heading << std::endl;
}

void Vehicle::print_spdu(Vehicle::ecdsa_spdu &spdu, bool valid) {
    std::cout << "SPDU received!" << std::endl;
    std::cout << "\tID:\t" << (int) spdu.vehicle_id << std::endl;
    std::cout << "\tValid:\t";
    valid ? std::cout << "TRUE" : std::cout << "FALSE";
    std::cout << std::endl;

    std::cout << "\tSent:\t" << std::chrono::system_clock::to_time_t(spdu.data.signedData.tbsData.headerInfo.timestamp) << std::endl;
}

void Vehicle::sign_message_ecdsa(Vehicle::ecdsa_spdu &spdu) {

    unsigned char hash[SHA256_DIGEST_LENGTH];
    sha256sum(&spdu.data.signedData.tbsData, sizeof(spdu.data.signedData.tbsData), hash);

    unsigned int signature_buffer_length = ECDSA_size(private_ec_key);
    auto signature = (unsigned char*) OPENSSL_malloc(signature_buffer_length);
    ecdsa_sign(hash, private_ec_key, &signature_buffer_length, signature);

    spdu.signature_buffer_length = signature_buffer_length;

    for(int i = 0; i < signature_buffer_length; i++) {
        spdu.signature[i] = signature[i];
    }

    OPENSSL_free(signature); // Don't forget to free!
}

bool Vehicle::verify_message_ecdsa(Vehicle::ecdsa_spdu &spdu, std::chrono::time_point<std::chrono::system_clock, std::chrono::microseconds> received_time, int vehicle_id) {
    // For detailed timing
    auto verify_start = std::chrono::high_resolution_clock::now();

    EC_KEY *verification_private_ec_key = nullptr, *verification_cert_private_ec_key = nullptr;

    load_key(vehicle_id, false, verification_private_ec_key);
    load_key(vehicle_id, true, verification_cert_private_ec_key);

    // Verify certificate signature
    auto cert_start = std::chrono::high_resolution_clock::now();
    unsigned char certificate_hash[SHA256_DIGEST_LENGTH];
    sha256sum(&spdu.data.signedData.cert, sizeof(spdu.data.signedData.cert), certificate_hash);
    bool cert_result = ecdsa_verify(certificate_hash, spdu.data.certificate_signature, &spdu.certificate_signature_buffer_length, verification_cert_private_ec_key);
    auto cert_end = std::chrono::high_resolution_clock::now();

    // Verify message signature
    auto msg_start = std::chrono::high_resolution_clock::now();
    unsigned char hash[SHA256_DIGEST_LENGTH];
    sha256sum(&spdu.data.signedData.tbsData, sizeof(spdu.data.signedData.tbsData), hash);
    bool sig_result = ecdsa_verify(hash, spdu.signature, &spdu.signature_buffer_length, verification_private_ec_key);
    auto msg_end = std::chrono::high_resolution_clock::now();

    // Verify time constraint: message is valid if less than 30 seconds (30000ms) have elapsed since transmission
    std::chrono::duration<double, std::milli> elapsed_time =  received_time -  spdu.data.signedData.tbsData.headerInfo.timestamp;
    bool recent = elapsed_time.count() < 30000;
    
    auto verify_end = std::chrono::high_resolution_clock::now();
    
    // Calculate individual verification times
    auto cert_time = std::chrono::duration_cast<std::chrono::microseconds>(cert_end - cert_start).count() / 1000.0;
    auto msg_time = std::chrono::duration_cast<std::chrono::microseconds>(msg_end - msg_start).count() / 1000.0;
    auto total_verify_time = std::chrono::duration_cast<std::chrono::microseconds>(verify_end - verify_start).count() / 1000.0;
    
    std::cout << "\tECDSA cert verification: " << (cert_result ? "PASS" : "FAIL") 
              << " (" << std::fixed << std::setprecision(3) << cert_time << " ms)" << std::endl;
    std::cout << "\tMessage signature verification: " << (sig_result ? "PASS" : "FAIL") 
              << " (" << std::fixed << std::setprecision(3) << msg_time << " ms)" << std::endl;
    std::cout << "\tTime check: " << (recent ? "PASS" : "FAIL") << std::endl;
    std::cout << "\tTotal verification time: " << std::fixed << std::setprecision(3) << total_verify_time << " ms" << std::endl;

    // Return result
    return cert_result && sig_result && recent;
}

void Vehicle::load_key(int number,  bool certificate, EC_KEY *&key_to_store){

    std::string temp = certificate ? "cert_keys/" + std::to_string(number) + "/p256.key" :
            "keys/" + std::to_string(number) + "/p256.key";

    const char* filepath = temp.c_str();

    FILE *fp = fopen(filepath,"r");
    if(fp != nullptr) {
        EVP_PKEY *key = nullptr;
        PEM_read_PrivateKey(fp, &key, nullptr, nullptr);
        key_to_store = nullptr;
        if (!key) {
            perror("Error while loading the key from file\n");
            exit(EXIT_FAILURE);
        }
        if (!(key_to_store = EVP_PKEY_get1_EC_KEY(key))) {
            perror("Error while getting EC key from loaded key\n");
            exit(EXIT_FAILURE);
        }
        fclose(fp); // Don't forget to close!
        EVP_PKEY_free(key); // Don't forget to free!
    }
    else {
        std::cout << filepath << std::endl;
        std::cout << "Error while opening file from path. Error number : " << errno << std::endl;
        exit(EXIT_FAILURE);
    }

}

void Vehicle::load_trace(int number) {
    std::string line;
    std::string word;

    std::fstream file("trace_files/" + std::to_string(number) + ".csv", std::ios::in);
    if(file.is_open()) {
        while(getline(file, line)) {
            timestep_data.clear();
            std::stringstream str(line);
            while(getline(str, word, ',')) {
                timestep_data.push_back(std::stof(word));
            }
            timestep.push_back(timestep_data);
        }
        file.close(); // Don't forget to close!
    }
    else {
        perror(("Error opening trace file for vehicle " + std::to_string(number)).c_str());
        exit(EXIT_FAILURE);
    }
}

// ========== NEW HYBRID FUNCTIONS (ADDED) ==========

// New: Hybrid transmit function
void Vehicle::transmit_hybrid(int num_msgs, bool test) {
    // create socket and send data
    int sockfd;
    struct sockaddr_in servaddr;

    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("socket creation failed");
        exit(EXIT_FAILURE);
    }

    memset(&servaddr, 0, sizeof(servaddr));

    servaddr.sin_family = AF_INET;
    if(test)
        servaddr.sin_port = htons(6666);
    else
        servaddr.sin_port = htons(52001);
    servaddr.sin_addr.s_addr = INADDR_ANY;

    for(int i = 0; i < num_msgs; i++) {
        // Start timing for wait time (message generation)
        auto start_wait = std::chrono::high_resolution_clock::now();
        
        hybrid_spdu next_spdu;
        generate_hybrid_spdu(next_spdu, i);
        
        // End timing for wait time
        auto end_wait = std::chrono::high_resolution_clock::now();
        auto wait_time = std::chrono::duration_cast<std::chrono::microseconds>(end_wait - start_wait).count() / 1000.0;
        
        // Send message
        sendto(sockfd, (struct hybrid_spdu *) &next_spdu, sizeof(next_spdu), MSG_CONFIRM,
               (const struct sockaddr *) &servaddr, sizeof(servaddr));
        
        metrics.total_messages_sent++;
        
        // Log to CSV
        {
            std::lock_guard<std::mutex> lock(metrics.csv_mutex);
            if (metrics.csv_file.is_open()) {
                auto now = std::chrono::system_clock::now();
                auto now_time_t = std::chrono::system_clock::to_time_t(now);
                metrics.csv_file << std::put_time(std::localtime(&now_time_t), "%Y-%m-%d %H:%M:%S") << ","
                                << (int)this->number << ","
                                << i << ","
                                << "SEND" << ","
                                << std::fixed << std::setprecision(3) << wait_time << ","
                                << "0" << ","  // No verify time for send
                                << wait_time << ","
                                << "N/A" << ","  // Valid
                                << "N/A" << ","  // ECDSA cert
                                << "N/A" << ","  // Falcon cert
                                << "N/A" << ","  // BSM sig
                                << "N/A" << ","  // Time check
                                << "0" << "\n";  // FLR will be calculated later
                metrics.csv_file.flush();
            }
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    close(sockfd);
}

// New: Hybrid receive function
void Vehicle::receive_hybrid(int num_msgs, bool test, bool tkgui, bool webgui) {
    int sockfd;
    struct sockaddr_in servaddr, cliaddr;

    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("socket creation failed");
        exit(EXIT_FAILURE);
    }

    memset(&servaddr, 0, sizeof(servaddr));
    memset(&cliaddr, 0, sizeof(cliaddr));

    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = INADDR_ANY;

    uint16_t port = test ? 6666 : 4444;
    servaddr.sin_port = htons(port);

    if(bind(sockfd, (const struct sockaddr *)&servaddr, sizeof(servaddr)) < 0) {
        perror("Socket bind failed");
        exit(EXIT_FAILURE);
    }

    /***********************************/
    // gui socket
    int sockfd2;
    struct sockaddr_in servaddr2;

    if ((sockfd2 = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("socket creation failed");
        exit(EXIT_FAILURE);
    }

    memset(&servaddr2, 0, sizeof(servaddr2));

    servaddr2.sin_family = AF_INET;

    int gui_port = -1;
    if(tkgui)
        gui_port = 9999;
    else
        gui_port = 8888;

    servaddr2.sin_port = htons(gui_port);
    servaddr2.sin_addr.s_addr = INADDR_ANY;
    /***********************************/

    unsigned int len;
    len = sizeof(cliaddr);

    hybrid_spdu incoming_spdu;
    int received_message_counter = 0;

    using timestamp = std::chrono::time_point<std::chrono::system_clock, std::chrono::microseconds>;

    while (received_message_counter < num_msgs) {
        // Start timing for receive
        auto start_receive = std::chrono::high_resolution_clock::now();
        
        if(test) {
            recvfrom(sockfd, (struct hybrid_spdu *) &incoming_spdu, sizeof(hybrid_spdu), 0, 
                     (struct sockaddr *) &cliaddr, (socklen_t *) &len);
        }
        else {
            // with DSRC headers (when data is from SDR), we have extra bytes
            uint8_t buffer[sizeof(hybrid_spdu) + 57];
            recvfrom(sockfd, &buffer, sizeof(buffer), 0, (struct sockaddr *) &cliaddr,
                     (socklen_t *) &len);

            uint8_t spdu_buffer[sizeof(incoming_spdu)];
            for(int i = sizeof(buffer) - 1, j = sizeof(incoming_spdu) - 1; i >= 57; i--, j--) {
                spdu_buffer[j] = buffer[i];
            }

            memcpy(&incoming_spdu, spdu_buffer, sizeof(incoming_spdu));
        }

        timestamp received_time = std::chrono::time_point_cast<std::chrono::microseconds>(std::chrono::system_clock::now());
        metrics.total_messages_received++;

        std::cout << "Hybrid Vehicle ID: " << incoming_spdu.vehicle_id << std::endl;
        int vehicle_id_number = incoming_spdu.vehicle_id;

        // Start timing for verification
        auto start_verify = std::chrono::high_resolution_clock::now();
        bool valid_spdu = verify_message_hybrid(incoming_spdu, received_time, vehicle_id_number);
        auto end_verify = std::chrono::high_resolution_clock::now();
        
        // Calculate timing metrics
        auto verify_time = std::chrono::duration_cast<std::chrono::microseconds>(end_verify - start_verify).count() / 1000.0;
        auto total_time = std::chrono::duration_cast<std::chrono::microseconds>(end_verify - start_receive).count() / 1000.0;
        
        if (valid_spdu) {
            metrics.total_messages_verified++;
        } else {
            metrics.total_messages_failed++;
        }

        // forward to GUI if applicable
        if(tkgui || webgui) {
            std::cout << "Heading:\t" << incoming_spdu.data.signedData.tbsData.message.heading << std::endl;
            packed_bsm_for_gui data_for_gui = {incoming_spdu.data.signedData.tbsData.message.latitude,
                                               incoming_spdu.data.signedData.tbsData.message.longitude,
                                               incoming_spdu.data.signedData.tbsData.message.elevation,
                                               incoming_spdu.data.signedData.tbsData.message.speed,
                                               incoming_spdu.data.signedData.tbsData.message.heading,
                                               valid_spdu,
                                               true,
                                               7,
                                               (float) vehicle_id_number};
            sendto(sockfd2, (struct packed_bsm_for_gui *) &data_for_gui, sizeof(data_for_gui),
                    MSG_CONFIRM, (const struct sockaddr *) &servaddr2, sizeof(servaddr2));
        }

        // Calculate FLR
        double flr = 0.0;
        if (metrics.total_messages_sent > 0) {
            flr = 1.0 - ((double)metrics.total_messages_received / (double)metrics.total_messages_sent);
        }
        
        // Log to CSV
        {
            std::lock_guard<std::mutex> lock(metrics.csv_mutex);
            if (metrics.csv_file.is_open()) {
                auto now = std::chrono::system_clock::now();
                auto now_time_t = std::chrono::system_clock::to_time_t(now);
                metrics.csv_file << std::put_time(std::localtime(&now_time_t), "%Y-%m-%d %H:%M:%S") << ","
                                << vehicle_id_number << ","
                                << received_message_counter << ","
                                << "RECEIVE" << ","
                                << "0" << ","  // No wait time for receive
                                << std::fixed << std::setprecision(3) << verify_time << ","
                                << total_time << ","
                                << (valid_spdu ? "TRUE" : "FALSE") << ","
                                << "N/A" << ","  // ECDSA cert (logged separately in verify function)
                                << "N/A" << ","  // Falcon cert
                                << "N/A" << ","  // BSM sig
                                << "N/A" << ","  // Time check
                                << std::fixed << std::setprecision(4) << flr << "\n";
                metrics.csv_file.flush();
            }
        }
        
        // print results
        for(int i = 0; i < 80; i++) std::cout << "-"; std::cout << std::endl;
        print_spdu_hybrid(incoming_spdu, valid_spdu);
        print_bsm_hybrid(incoming_spdu);
        std::cout << "Performance Metrics:" << std::endl;
        std::cout << "\tVerification Time: " << std::fixed << std::setprecision(3) << verify_time << " ms" << std::endl;
        std::cout << "\tTotal Processing Time: " << std::fixed << std::setprecision(3) << total_time << " ms" << std::endl;
        std::cout << "\tFrame Loss Ratio: " << std::fixed << std::setprecision(4) << flr 
                  << " (Sent: " << metrics.total_messages_sent 
                  << ", Received: " << metrics.total_messages_received << ")" << std::endl;
        std::cout << "\tVerification Success Rate: " 
                  << std::fixed << std::setprecision(2) 
                  << (metrics.total_messages_received > 0 ? 
                      (double)metrics.total_messages_verified / metrics.total_messages_received * 100 : 0) 
                  << "%" << std::endl;
        received_message_counter++;
    }
    close(sockfd2);
    exit(0);
}

// New: Generate hybrid SPDU
void Vehicle::generate_hybrid_spdu(Vehicle::hybrid_spdu &spdu, int timestep) {
    spdu.vehicle_id = this->number;

    // BSM (same as ECDSA)
    spdu.data.signedData.tbsData.message = generate_bsm(timestep);

    // timestamp
    using timestamp = std::chrono::time_point<std::chrono::system_clock, std::chrono::microseconds>;
    timestamp ts = std::chrono::time_point_cast<std::chrono::microseconds>(std::chrono::system_clock::now());
    spdu.data.signedData.tbsData.headerInfo.timestamp = ts;

    // Use hybrid certificate
    spdu.data.signedData.cert = vehicle_certificate_hybrid;

    // Sign the certificate with both ECDSA and Falcon (dual signatures)
    sign_certificate_hybrid(spdu);

    // Sign the BSM with ECDSA only (Partially Hybrid approach)
    sign_message_ecdsa_hybrid(spdu);
}

// New: Sign certificate with both ECDSA and Falcon
void Vehicle::sign_certificate_hybrid(Vehicle::hybrid_spdu &spdu) {
    // Create hash of the certificate
    unsigned char certificate_digest[SHA256_DIGEST_LENGTH];
    sha256sum(&spdu.data.signedData.cert, sizeof(spdu.data.signedData.cert), certificate_digest);

    // 1. ECDSA signature on certificate
    ecdsa_sign(certificate_digest, cert_private_ec_key, &certificate_buffer_length, certificate_signature);

    // 2. Falcon signature on certificate
    size_t falcon_cert_sig_len = OQS_SIG_falcon_512_length_signature;
    falcon_sign(falcon_certificate_signature, falcon_cert_sig_len, 
                certificate_digest, SHA256_DIGEST_LENGTH, 
                cert_private_falcon_key.get());

    // Copy signatures into SPDU
    spdu.certificate_signature_buffer_length = certificate_buffer_length;
    spdu.falcon_certificate_signature_buffer_length = falcon_cert_sig_len;
    
    for(int i = 0; i < certificate_buffer_length; i++) {
        spdu.data.signedData.ecdsa_certificate_signature[i] = certificate_signature[i];
    }
    
    for(int i = 0; i < falcon_cert_sig_len; i++) {
        spdu.data.signedData.falcon_certificate_signature[i] = falcon_certificate_signature[i];
    }
}

// New: Sign BSM with ECDSA only (Partially Hybrid)
void Vehicle::sign_message_ecdsa_hybrid(Vehicle::hybrid_spdu &spdu) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    sha256sum(&spdu.data.signedData.tbsData, sizeof(spdu.data.signedData.tbsData), hash);

    unsigned int signature_buffer_length = ECDSA_size(private_ec_key);
    auto signature = (unsigned char*) OPENSSL_malloc(signature_buffer_length);
    ecdsa_sign(hash, private_ec_key, &signature_buffer_length, signature);

    spdu.signature_buffer_length = signature_buffer_length;

    for(int i = 0; i < signature_buffer_length; i++) {
        spdu.signature[i] = signature[i];
    }

    OPENSSL_free(signature);
}

// New: Verify hybrid message
bool Vehicle::verify_message_hybrid(Vehicle::hybrid_spdu &spdu, 
                                   std::chrono::time_point<std::chrono::system_clock, std::chrono::microseconds> received_time, 
                                   int vehicle_id) {

    // For detailed timing of each verification step
    auto verify_start = std::chrono::high_resolution_clock::now();
    
    EC_KEY *verification_private_ec_key = nullptr, *verification_cert_private_ec_key = nullptr;
    uint8_t *verification_falcon_public_key = nullptr, *verification_cert_falcon_public_key = nullptr;

    // Load ECDSA keys
    load_key(vehicle_id, false, verification_private_ec_key);
    load_key(vehicle_id, true, verification_cert_private_ec_key);
    
    // Load Falcon keys
    load_falcon_key(vehicle_id, false, verification_falcon_public_key);
    load_falcon_key(vehicle_id, true, verification_cert_falcon_public_key);

    // Verify hybrid certificate signatures (both ECDSA and Falcon)
    unsigned char certificate_hash[SHA256_DIGEST_LENGTH];
    sha256sum(&spdu.data.signedData.cert, sizeof(spdu.data.signedData.cert), certificate_hash);
    
    // Verify ECDSA certificate signature
    auto ecdsa_start = std::chrono::high_resolution_clock::now();
    bool ecdsa_cert_result = ecdsa_verify(certificate_hash, spdu.data.signedData.ecdsa_certificate_signature, 
                                         &spdu.certificate_signature_buffer_length, 
                                         verification_cert_private_ec_key);
    auto ecdsa_end = std::chrono::high_resolution_clock::now();
    
    // Verify Falcon certificate signature
    auto falcon_start = std::chrono::high_resolution_clock::now();
    bool falcon_cert_result = falcon_verify(certificate_hash, SHA256_DIGEST_LENGTH,
                                           spdu.data.signedData.falcon_certificate_signature,
                                           spdu.falcon_certificate_signature_buffer_length,
                                           verification_cert_falcon_public_key);
    auto falcon_end = std::chrono::high_resolution_clock::now();

    // Verify BSM signature (ECDSA only)
    auto bsm_start = std::chrono::high_resolution_clock::now();
    unsigned char hash[SHA256_DIGEST_LENGTH];
    sha256sum(&spdu.data.signedData.tbsData, sizeof(spdu.data.signedData.tbsData), hash);
    bool bsm_sig_result = ecdsa_verify(hash, spdu.signature, &spdu.signature_buffer_length, verification_private_ec_key);
    auto bsm_end = std::chrono::high_resolution_clock::now();

    // Verify time constraint
    std::chrono::duration<double, std::milli> elapsed_time = received_time - spdu.data.signedData.tbsData.headerInfo.timestamp;
    bool recent = elapsed_time.count() < 30000;

    // Certificate is valid only if BOTH ECDSA AND Falcon signatures are valid
    bool cert_result = ecdsa_cert_result && falcon_cert_result;
    
    auto verify_end = std::chrono::high_resolution_clock::now();
    
    // Calculate individual verification times
    auto ecdsa_time = std::chrono::duration_cast<std::chrono::microseconds>(ecdsa_end - ecdsa_start).count() / 1000.0;
    auto falcon_time = std::chrono::duration_cast<std::chrono::microseconds>(falcon_end - falcon_start).count() / 1000.0;
    auto bsm_time = std::chrono::duration_cast<std::chrono::microseconds>(bsm_end - bsm_start).count() / 1000.0;
    auto total_verify_time = std::chrono::duration_cast<std::chrono::microseconds>(verify_end - verify_start).count() / 1000.0;

    std::cout << "\tECDSA cert verification: " << (ecdsa_cert_result ? "PASS" : "FAIL") 
              << " (" << std::fixed << std::setprecision(3) << ecdsa_time << " ms)" << std::endl;
    std::cout << "\tFalcon cert verification: " << (falcon_cert_result ? "PASS" : "FAIL") 
              << " (" << std::fixed << std::setprecision(3) << falcon_time << " ms)" << std::endl;
    std::cout << "\tBSM signature verification: " << (bsm_sig_result ? "PASS" : "FAIL") 
              << " (" << std::fixed << std::setprecision(3) << bsm_time << " ms)" << std::endl;
    std::cout << "\tTime check: " << (recent ? "PASS" : "FAIL") << std::endl;
    std::cout << "\tTotal verification time: " << std::fixed << std::setprecision(3) << total_verify_time << " ms" << std::endl;

   // 메모리 정리 (마지막에)
    if(verification_falcon_public_key) {
        delete[] verification_falcon_public_key;
        verification_falcon_public_key = nullptr;
    }
    if(verification_cert_falcon_public_key) {
        delete[] verification_cert_falcon_public_key;
        verification_cert_falcon_public_key = nullptr;
    }
    return cert_result && bsm_sig_result && recent;
}
// Hex conversion utility functions (add these first)
uint8_t hex_char_to_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

size_t hex_string_to_binary(const std::string& hex_str, uint8_t* binary_output, size_t max_output_size) {
    std::string clean_hex;
    for (char c : hex_str) {
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
            clean_hex += c;
        }
    }
    
    if (clean_hex.length() % 2 != 0) {
        std::cout << "Error: Hex string must have even number of characters" << std::endl;
        return 0;
    }
    
    size_t binary_length = clean_hex.length() / 2;
    if (binary_length > max_output_size) {
        std::cout << "Error: Binary data too large for output buffer" << std::endl;
        return 0;
    }
    
    for (size_t i = 0; i < binary_length; i++) {
        uint8_t high_nibble = hex_char_to_value(clean_hex[i * 2]);
        uint8_t low_nibble = hex_char_to_value(clean_hex[i * 2 + 1]);
        binary_output[i] = (high_nibble << 4) | low_nibble;
    }
    
    return binary_length;
}
// 올바른 hex 읽기 버전
void Vehicle::load_falcon_key(int number, bool certificate, uint8_t *&key_to_store) {
    std::string pub_file = "falcon_keys/" + std::to_string(number) + "/falcon.pub";
    
    std::ifstream file(pub_file);  // 텍스트 모드로 파일 열기
    if (file.is_open()) {  // file.is_open() 사용 (fp 아님!)
        // Read hex string
        std::string hex_content((std::istreambuf_iterator<char>(file)),
                               std::istreambuf_iterator<char>());
        file.close();
        
        // Convert hex to binary
        key_to_store = new uint8_t[OQS_SIG_falcon_512_length_public_key];
        size_t binary_length = hex_string_to_binary(hex_content, key_to_store, OQS_SIG_falcon_512_length_public_key);
        
        if (binary_length != OQS_SIG_falcon_512_length_public_key) {
            std::cout << "Error: Expected " << OQS_SIG_falcon_512_length_public_key 
                      << " bytes, got " << binary_length << " from " << pub_file << std::endl;
            delete[] key_to_store;
            key_to_store = nullptr;
            exit(EXIT_FAILURE);
        }
        
        std::cout << "Successfully loaded Falcon public key from " << pub_file << std::endl;
    }
    else {
        std::cout << "Error opening Falcon public key file: " << pub_file << std::endl;
        exit(EXIT_FAILURE);
    }
}



// Load Falcon private key from hex file (falcon_keys ONLY)
void Vehicle::load_falcon_private_key(int number, bool certificate, std::unique_ptr<uint8_t[]> &key_to_store) {
    std::string key_file = "falcon_keys/" + std::to_string(number) + "/falcon.key";  // Always falcon_keys
    
    std::ifstream file(key_file);
    if (file.is_open()) {
        // Read hex string
        std::string hex_content((std::istreambuf_iterator<char>(file)),
                               std::istreambuf_iterator<char>());
        file.close();
        
        // Convert hex to binary
        key_to_store = std::make_unique<uint8_t[]>(OQS_SIG_falcon_512_length_secret_key);
        size_t binary_length = hex_string_to_binary(hex_content, key_to_store.get(), OQS_SIG_falcon_512_length_secret_key);
        
        if (binary_length != OQS_SIG_falcon_512_length_secret_key) {
            std::cout << "Error: Expected " << OQS_SIG_falcon_512_length_secret_key 
                      << " bytes, got " << binary_length << " from " << key_file << std::endl;
            key_to_store.reset();
            exit(EXIT_FAILURE);
        }
        
        std::cout << "Successfully loaded Falcon private key from " << key_file << std::endl;
    }
    else {
        std::cout << "Error opening Falcon private key file: " << key_file << std::endl;
        exit(EXIT_FAILURE);
    }
}


// Initialize hybrid certificate (falcon_keys ONLY)
void Vehicle::initialize_hybrid_certificate() {
    // Set common certificate fields
    vehicle_certificate_hybrid.commonCertFields.version = 4;
    vehicle_certificate_hybrid.commonCertFields.issuer = 128;
    vehicle_certificate_hybrid.commonCertFields.hostname = "hybrid_vehicle";
    vehicle_certificate_hybrid.commonCertFields.craca_id = 0;
    vehicle_certificate_hybrid.commonCertFields.crlseries = 0;
    vehicle_certificate_hybrid.commonCertFields.validity_period_start = 
        std::chrono::time_point_cast<std::chrono::seconds>(std::chrono::system_clock::now());
    vehicle_certificate_hybrid.commonCertFields.validity_period_choice = 132;
    vehicle_certificate_hybrid.commonCertFields.validity_period_duration = 5;
    
    // Load Falcon public key into certificate (falcon_keys ONLY)
    std::string falcon_pub_file = "falcon_keys/" + std::to_string(number) + "/falcon.pub";
    std::ifstream file(falcon_pub_file);
    if (file.is_open()) {
        // Read hex string
        std::string hex_content((std::istreambuf_iterator<char>(file)),
                               std::istreambuf_iterator<char>());
        file.close();
        
        // Convert hex to binary
        size_t binary_length = hex_string_to_binary(hex_content, vehicle_certificate_hybrid.falcon_signing_public_key, 
                                                   OQS_SIG_falcon_512_length_public_key);
        
        if (binary_length != OQS_SIG_falcon_512_length_public_key) {
            std::cout << "Error reading Falcon public key for certificate from " << falcon_pub_file << std::endl;
            exit(EXIT_FAILURE);
        }
        
        std::cout << "Hybrid certificate initialized with Falcon public key" << std::endl;
    }
    else {
        std::cout << "Error opening Falcon public key file for certificate: " << falcon_pub_file << std::endl;
        exit(EXIT_FAILURE);
    }
}

// New: Print functions for hybrid
void Vehicle::print_bsm_hybrid(Vehicle::hybrid_spdu &spdu) {
    std::cout << "Hybrid BSM received!" << std::endl;
    std::cout << "\tLocation:\t";
    std::cout << spdu.data.signedData.tbsData.message.latitude;
    std::cout << ", ";
    std::cout << spdu.data.signedData.tbsData.message.longitude;
    std::cout <<", ";
    std::cout << spdu.data.signedData.tbsData.message.elevation;
    std::cout << std::endl;
    std::cout << "\tSpeed:\t\t" << spdu.data.signedData.tbsData.message.speed << std::endl;
    std::cout << "\tHeading:\t" << spdu.data.signedData.tbsData.message.heading << std::endl;
}

void Vehicle::print_spdu_hybrid(Vehicle::hybrid_spdu &spdu, bool valid) {
    std::cout << "Hybrid SPDU received!" << std::endl;
    std::cout << "\tID:\t" << (int) spdu.vehicle_id << std::endl;
    std::cout << "\tValid:\t";
    valid ? std::cout << "TRUE" : std::cout << "FALSE";
    std::cout << std::endl;
    std::cout << "\tSent:\t" << std::chrono::system_clock::to_time_t(spdu.data.signedData.tbsData.headerInfo.timestamp) << std::endl;
    std::cout << "\tCertificate: ECDSA + Falcon dual signatures" << std::endl;
}
