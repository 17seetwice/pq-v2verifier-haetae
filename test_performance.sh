#!/bin/bash

echo "==================================================="
echo "PQ-V2Verifier Performance Testing Script"
echo "==================================================="
echo ""

# Function to run test
run_test() {
    local mode=$1
    local test_name=$2
    
    echo "---------------------------------------------------"
    echo "Test: $test_name"
    echo "---------------------------------------------------"
    
    # Clean up any previous CSV files
    rm -f performance_metrics_*.csv
    
    # Start receiver in background
    if [ "$mode" == "hybrid" ]; then
        echo "Starting receiver in HYBRID mode..."
        ./build/pq-v2verifier dsrc receiver nogui --test --hybrid > receiver_$mode.log 2>&1 &
    else
        echo "Starting receiver in ECDSA mode..."
        ./build/pq-v2verifier dsrc receiver nogui --test > receiver_$mode.log 2>&1 &
    fi
    RECEIVER_PID=$!
    
    # Wait for receiver to initialize
    sleep 2
    
    # Start transmitter
    if [ "$mode" == "hybrid" ]; then
        echo "Starting transmitter in HYBRID mode..."
        ./build/pq-v2verifier dsrc transmitter nogui --test --hybrid > transmitter_$mode.log 2>&1
    else
        echo "Starting transmitter in ECDSA mode..."
        ./build/pq-v2verifier dsrc transmitter nogui --test > transmitter_$mode.log 2>&1
    fi
    
    # Wait for receiver to finish processing
    sleep 3
    
    # Kill receiver if still running
    if ps -p $RECEIVER_PID > /dev/null; then
        kill $RECEIVER_PID 2>/dev/null
    fi
    
    # Display results
    echo ""
    echo "Results for $test_name:"
    echo "------------------------"
    
    # Check if CSV file was created
    if ls performance_metrics_*.csv 1> /dev/null 2>&1; then
        echo "Performance metrics saved to:"
        ls performance_metrics_*.csv
        echo ""
        echo "Sample metrics from CSV:"
        # Show last 5 lines excluding comments
        grep -v "^#" performance_metrics_*.csv | tail -5 | head -3
        echo ""
        
        # Calculate and display summary statistics
        echo "Summary Statistics:"
        if [ -f performance_metrics_0.csv ]; then
            awk -F',' '
            BEGIN { 
                total_verify_time = 0; 
                count = 0; 
                min_verify = 999999; 
                max_verify = 0;
            }
            /RECEIVE/ { 
                verify_time = $6;
                if (verify_time > 0) {
                    total_verify_time += verify_time;
                    count++;
                    if (verify_time < min_verify) min_verify = verify_time;
                    if (verify_time > max_verify) max_verify = verify_time;
                }
            }
            END {
                if (count > 0) {
                    avg_verify = total_verify_time / count;
                    printf "  Average Verification Time: %.3f ms\n", avg_verify;
                    printf "  Min Verification Time: %.3f ms\n", min_verify;
                    printf "  Max Verification Time: %.3f ms\n", max_verify;
                    printf "  Total Messages Processed: %d\n", count;
                }
            }' performance_metrics_0.csv
        fi
    else
        echo "No performance metrics file generated."
    fi
    
    # Show any errors from logs
    if grep -q "Error\|error\|FAIL" receiver_$mode.log; then
        echo ""
        echo "Errors found in receiver log:"
        grep "Error\|error\|FAIL" receiver_$mode.log | head -5
    fi
    
    echo ""
}

# Main execution
cd /home/user/pq-v2verifier-haetae

# Test 1: ECDSA Only Mode
echo "Test 1: ECDSA Only Mode"
run_test "ecdsa" "ECDSA-only authentication"

# Save ECDSA results
mkdir -p test_results
mv performance_metrics_*.csv test_results/ecdsa_metrics.csv 2>/dev/null
mv *.log test_results/ 2>/dev/null

# Test 2: Hybrid Mode (ECDSA + Haetae)
echo "Test 2: Hybrid Mode (ECDSA + Haetae)"
run_test "hybrid" "Hybrid ECDSA+Haetae authentication"

# Save Hybrid results
mv performance_metrics_*.csv test_results/hybrid_metrics.csv 2>/dev/null
mv *.log test_results/ 2>/dev/null

echo "==================================================="
echo "Performance Testing Complete!"
echo "Results saved in test_results/"
echo "==================================================="

# Compare results if both tests completed
if [ -f test_results/ecdsa_metrics.csv ] && [ -f test_results/hybrid_metrics.csv ]; then
    echo ""
    echo "Performance Comparison:"
    echo "-----------------------"
    
    ecdsa_avg=$(awk -F',' '/RECEIVE/ {sum+=$6; count++} END {if(count>0) printf "%.3f", sum/count}' test_results/ecdsa_metrics.csv)
    hybrid_avg=$(awk -F',' '/RECEIVE/ {sum+=$6; count++} END {if(count>0) printf "%.3f", sum/count}' test_results/hybrid_metrics.csv)
    
    echo "ECDSA Average Verification Time: $ecdsa_avg ms"
    echo "Hybrid Average Verification Time: $hybrid_avg ms"
    
    if command -v bc &> /dev/null && [ ! -z "$ecdsa_avg" ] && [ ! -z "$hybrid_avg" ]; then
        overhead=$(echo "scale=2; (($hybrid_avg - $ecdsa_avg) / $ecdsa_avg) * 100" | bc)
        echo "Overhead of Hybrid mode: $overhead%"
    fi
fi