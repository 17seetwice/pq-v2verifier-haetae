// Copyright (c) 2022. Geoff Twardokus
// Reuse permitted under the MIT License as specified in the LICENSE file within this project.
// Modified to support Partially Hybrid (ECDSA + Falcon) implementation

#ifndef CPP_VEHICLE_H
#define CPP_VEHICLE_H

#include <string>
#include <vector>
#include <openssl/sha.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include "ieee16092.h"
#include "bsm.h"
#include "v2vcrypto.h"
#include <memory>

// ✅ 이 부분을 Vehicle 클래스 선언보다 앞에 위치시켜야 합니다.
struct EC_KEY_Deleter {
    void operator()(EC_KEY* key) const {
        if (key) EC_KEY_free(key);
    }
};
class Vehicle {
private:
    std::string hostname;
    uint8_t number;
    
    EC_KEY *private_ec_key = nullptr, *cert_private_ec_key = nullptr;
    
    // Falcon keys (new)
// Falcon keys (배열을 위한 스마트 포인터 사용)
	std::unique_ptr<uint8_t[]> private_falcon_key;
	std::unique_ptr<uint8_t[]> cert_private_falcon_key;
    
    // Certificates
    ecdsa_explicit_certificate vehicle_certificate_ecdsa;
    hybrid_explicit_certificate vehicle_certificate_hybrid; // New hybrid certificate
    
    // Signature buffers
    unsigned char certificate_signature[72];
    unsigned char falcon_certificate_signature[OQS_SIG_falcon_512_length_signature];
    unsigned int certificate_buffer_length;
    size_t falcon_certificate_buffer_length;
    
    // Movement data
    std::vector<std::vector<float>> timestep;
    std::vector<float> timestep_data;

    // Original ECDSA SPDU structure
    struct ecdsa_spdu {
        uint8_t vehicle_id;
        uint32_t llc_dsap_ssap = 43690;
        uint8_t  llc_control = 3;
        uint32_t llc_type = 35036;
        uint8_t wsmp_n_subtype_opt_version = 3;
        uint8_t wsmp_n_tpid = 0;
        uint8_t wsmp_t_header_length_and_psid = 32;
        uint8_t wsmp_t_length = 0;
        unsigned int signature_buffer_length;
        unsigned int certificate_signature_buffer_length;
        ieee1609dot2data_ecdsa_explicit data;
        unsigned char signature[72]; // 72 bytes is the size of the DER-encoded ECDSA signature
    };

    // New: Hybrid SPDU structure
    struct hybrid_spdu {
        uint8_t vehicle_id;
        uint32_t llc_dsap_ssap = 43690;
        uint8_t  llc_control = 3;
        uint32_t llc_type = 35036;
        uint8_t wsmp_n_subtype_opt_version = 3;
        uint8_t wsmp_n_tpid = 0;
        uint8_t wsmp_t_header_length_and_psid = 32;
        uint8_t wsmp_t_length = 0;
        unsigned int signature_buffer_length;
        unsigned int certificate_signature_buffer_length;
        size_t falcon_certificate_signature_buffer_length;
        ieee1609dot2data_hybrid_explicit data;
        unsigned char signature[72]; // BSM signature (still ECDSA only in Partially Hybrid)
    };

    // Private methods
    void generate_ecdsa_spdu(Vehicle::ecdsa_spdu &spdu, int timestep);
    void generate_hybrid_spdu(Vehicle::hybrid_spdu &spdu, int timestep); // New
    
    bsm generate_bsm(int timestep);
    
    // Display methods
    static void print_bsm(Vehicle::ecdsa_spdu &spdu);
    static void print_bsm_hybrid(Vehicle::hybrid_spdu &spdu); // New
    static void print_spdu(Vehicle::ecdsa_spdu &spdu, bool valid);
    static void print_spdu_hybrid(Vehicle::hybrid_spdu &spdu, bool valid); // New
    
    // Key loading methods
    static void load_key(int number, bool certificate, EC_KEY *&key_to_store);
    static void load_falcon_key(int number, bool certificate, uint8_t *&key_to_store); // New
    static void load_falcon_private_key(int number, bool certificate, std::unique_ptr<uint8_t[]> &key_to_store); // New
    
    void load_trace(int number);
    
    // Signing methods
    void sign_message_ecdsa(Vehicle::ecdsa_spdu &spdu);
    void sign_message_ecdsa_hybrid(Vehicle::hybrid_spdu &spdu); // New - BSM signing for hybrid
    void sign_certificate_hybrid(Vehicle::hybrid_spdu &spdu); // New - Certificate dual signing
    
    // Verification methods
    bool verify_message_ecdsa(Vehicle::ecdsa_spdu &spdu, 
                             std::chrono::time_point<std::chrono::system_clock, std::chrono::microseconds> received_time, 
                             int vehicle_id);
    bool verify_message_hybrid(Vehicle::hybrid_spdu &spdu, 
                              std::chrono::time_point<std::chrono::system_clock, std::chrono::microseconds> received_time, 
                              int vehicle_id); // New
    
    // Certificate initialization
    void initialize_hybrid_certificate(); // New

public:
 // Constructor and destructor declarations only
    Vehicle(std::string hostname, int number); // 생성자
    ~Vehicle();           // ✅ 선언만
     // ======================= 수정/추가된 부분 2 =======================
    // 복사 방지
    Vehicle(const Vehicle&) = delete;
    Vehicle& operator=(const Vehicle&) = delete;

    // 이동(Move) 허용
    Vehicle(Vehicle&&) = default;
    Vehicle& operator=(Vehicle&&) = default;
    // =================================================================
    
    
    std::string get_hostname();
    
    // Communication methods (existing interface preserved)
    void transmit(int num_msgs, bool test);
    static void transmit_static(void* arg, int num_msgs, bool test) {
        auto* v = (Vehicle*) arg;
        v->transmit(num_msgs, test);
    };
    void receive(int num_msgs, bool test, bool tkgui, bool webgui);
    
    // New methods for hybrid mode
    void transmit_hybrid(int num_msgs, bool test);
    void receive_hybrid(int num_msgs, bool test, bool tkgui, bool webgui);
};

#endif //CPP_VEHICLE_H 
