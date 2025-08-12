// Copyright (c) 2022. Geoff Twardokus
// Reuse permitted under the MIT License as specified in the LICENSE file within this project.

#include <iostream>
#include <thread>
#include <boost/property_tree/ptree.hpp>
#include <boost/property_tree/json_parser.hpp>

#include "Vehicle.h"
#include "arguments.h"


void print_usage() {
    std::cout << "Usage: v2verifer {dsrc | cv2x} {transmitter | receiver} {tkgui | webgui | nogui} [--test] [--hybrid]" << std::endl;
    std::cout << "Options:" << std::endl;
    std::cout << "  --test    Use test mode (different ports)" << std::endl;
    std::cout << "  --hybrid  Use hybrid (ECDSA+Haetae) mode" << std::endl;
}

int main(int argc, char *argv[]) {

    if(argc < 4 || argc > 6) {
        print_usage();
        exit(EXIT_FAILURE);
    }

    program_arguments args;
    bool hybrid_mode = false;

    if(std::string(argv[1]) == "dsrc")
        args.tech_choice = DSRC;
    else if(std::string(argv[1]) == "cv2x")
        args.tech_choice = CV2X;
    else {
        std::cout << "Error: first argument must be DSRC or C_V2X" << std::endl;
        print_usage();
        exit(EXIT_FAILURE);
    }

    if(std::string(argv[2]) == "transmitter") {
        args.sim_mode = TRANSMITTER;
    }
    else if(std::string(argv[2]) == "receiver")
        args.sim_mode = RECEIVER;
    else {
        std::cout << R"(Error: second argument must be "transmitter" or "receiver")" << std::endl;
        print_usage();
        exit(EXIT_FAILURE);
    }

    if(std::string(argv[3]) == "tkgui")
    args.tkgui = true;
    else if(std::string(argv[3]) == "webgui")
        args.webgui = true;
    else if(std::string(argv[3]) == "nogui") {
        args.tkgui = false;
        args.webgui = false;
    }
    else {
        std::cout << R"(Error: third argument must be "tkgui, webgui, or nogui")" << std::endl;
        print_usage();
        exit(EXIT_FAILURE);
    }

    // Parse optional arguments
    for(int i = 4; i < argc; i++) {
        if (std::string(argv[i]) == "--test") {
            args.test = true;
        } else if (std::string(argv[i]) == "--hybrid") {
            hybrid_mode = true;
        } else {
            std::cout << "Error: unknown argument " << i << ": " << argv[i] << std::endl;
            print_usage();
            exit(EXIT_FAILURE);
        }
    }

    boost::property_tree::ptree tree;
    boost::property_tree::json_parser::read_json("config.json",tree);

    auto num_vehicles = tree.get<uint8_t>("scenario.numVehicles");
    auto num_msgs = tree.get<uint16_t>("scenario.numMessages");

    if(args.sim_mode == TRANSMITTER) {
        if (hybrid_mode) {
            std::cout << "Starting transmitter in HYBRID mode (ECDSA + Haetae)" << std::endl;
        } else {
            std::cout << "Starting transmitter in ECDSA-only mode" << std::endl;
        }
        
        std::vector<Vehicle> vehicles;
        std::vector<std::thread> workers;

        // initialize vehicles - has to be in a separate loop to prevent vector issues
        for(int i = 0; i < num_vehicles; i++) {
	vehicles.emplace_back(Vehicle("vehicle-" + std::to_string(i), i));
        }

        // start a thread for each vehicle
        for(int i = 0; i < num_vehicles; i++) {
            if (hybrid_mode) {
                // Use lambda for hybrid mode since we don't have transmit_hybrid_static
                workers.emplace_back(std::thread([&vehicles, i, num_msgs, &args]() {
                    vehicles.at(i).transmit_hybrid(num_msgs, args.test);
                }));
            } else {
                workers.emplace_back(std::thread(vehicles.at(i).transmit_static, &vehicles.at(i), num_msgs, args.test));
            }
        }

        // wait for each vehicle thread to finish
        for(int i = 0; i < num_vehicles; i++) {
            workers.at(i).join();
        }

    }
    else if (args.sim_mode == RECEIVER) {
	Vehicle v1("vehicle-0", 0);
        if (hybrid_mode) {
            std::cout << "Starting receiver in HYBRID mode (ECDSA + Haetae)" << std::endl;
            v1.receive_hybrid(num_msgs * num_vehicles, args.test, args.tkgui, args.webgui);
        } else {
            std::cout << "Starting receiver in ECDSA-only mode" << std::endl;
            v1.receive(num_msgs * num_vehicles, args.test, args.tkgui, args.webgui);
        }
    }



}
