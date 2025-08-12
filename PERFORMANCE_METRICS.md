# Performance Metrics Implementation for PQ-V2Verifier

## Overview
This implementation adds comprehensive performance measurement and logging capabilities to PQ-V2Verifier, enabling detailed analysis of both ECDSA-only and Hybrid (ECDSA + Haetae) authentication modes.

## Key Features

### 1. Performance Metrics Measured
- **Wait Time**: Time taken for message generation (from start of generation to sending)
- **Verify Time**: Time taken for message verification (from receipt to verification completion)
- **Total Processing Time**: End-to-end processing time for received messages
- **Frame Loss Ratio (FLR)**: Ratio of lost messages to total sent messages
- **Individual Verification Times**: Separate timing for ECDSA cert, Haetae cert, and BSM signature verification

### 2. CSV Logging
All performance data is automatically logged to CSV files:
- Filename format: `performance_metrics_<vehicle_id>.csv`
- Headers include: Timestamp, Vehicle_ID, Message_ID, Operation, Wait_Time_ms, Verify_Time_ms, Total_Time_ms, Valid, FLR
- Summary statistics are appended at the end of each session

### 3. Real-time Console Output
Enhanced console output showing:
- Verification results for each component (ECDSA cert, Haetae cert, BSM signature, time check)
- Individual timing for each verification step
- Running statistics (FLR, success rate)

## Usage

### Basic Commands

#### ECDSA-only Mode:
```bash
# Receiver (Terminal 1)
./build/pq-v2verifier dsrc receiver nogui --test

# Transmitter (Terminal 2)
./build/pq-v2verifier dsrc transmitter nogui --test
```

#### Hybrid Mode (ECDSA + Haetae):
```bash
# Receiver (Terminal 1)
./build/pq-v2verifier dsrc receiver nogui --test --hybrid

# Transmitter (Terminal 2)
./build/pq-v2verifier dsrc transmitter nogui --test --hybrid
```

### Automated Testing
Use the provided test script for comprehensive testing:
```bash
./test_performance.sh
```

This script will:
1. Run tests in both ECDSA and Hybrid modes
2. Collect performance metrics
3. Save results to `test_results/` directory
4. Display comparison statistics

### Analysis
Analyze collected CSV files using the Python script:
```bash
python3 analyze_results.py
```

This will provide:
- Detailed statistics for each mode
- Comparison between ECDSA and Hybrid modes
- Performance overhead calculations

## Output Files

### CSV Format
```csv
Timestamp,Vehicle_ID,Message_ID,Operation,Wait_Time_ms,Verify_Time_ms,Total_Time_ms,Valid,ECDSA_Cert_Valid,Haetae_Cert_Valid,BSM_Sig_Valid,Time_Check_Valid,FLR
2024-01-01 10:00:00,0,0,SEND,1.234,0,1.234,N/A,N/A,N/A,N/A,N/A,0
2024-01-01 10:00:01,0,0,RECEIVE,0,5.678,6.123,TRUE,N/A,N/A,N/A,N/A,0.0000
```

### Console Output Example
```
Hybrid Vehicle ID: 0
	ECDSA cert verification: PASS (1.234 ms)
	Haetae cert verification: PASS (2.345 ms)
	BSM signature verification: PASS (0.567 ms)
	Time check: PASS
	Total verification time: 4.146 ms
Performance Metrics:
	Verification Time: 4.146 ms
	Total Processing Time: 4.500 ms
	Frame Loss Ratio: 0.0000 (Sent: 100, Received: 100)
	Verification Success Rate: 100.00%
```

## Implementation Details

### Modified Files
1. **Vehicle.cpp**: Added timing measurements, CSV logging, and enhanced verification output
2. **main.cpp**: Added `--hybrid` command-line option for mode selection
3. **Vehicle.h**: Structure remains unchanged, implementation enhanced

### Key Improvements
- Thread-safe CSV logging using mutex
- Atomic counters for message statistics
- High-resolution timing using `std::chrono::high_resolution_clock`
- Automatic CSV file management with summary statistics

## Performance Comparison (Expected Results)

Based on the Partially Hybrid approach:
- **ECDSA-only Mode**: Baseline performance
- **Hybrid Mode**: Expected 15-30% overhead due to dual certificate verification
- **Frame Loss Ratio**: Should be near 0 in test mode (loopback)

## Troubleshooting

### No CSV files generated
- Check write permissions in the directory
- Ensure at least one message is sent/received
- Look for error messages in console output

### Timing measurements show 0
- Verify that operations are actually being performed
- Check system clock resolution
- Ensure proper build with timing code included

### Analysis script errors
- Ensure Python 3 is installed
- Check that CSV files exist and are not corrupted
- Verify file permissions

## Future Enhancements
- Support for multiple simultaneous vehicles
- Network latency measurement
- Throughput analysis
- GUI integration for real-time visualization
- Database storage for long-term analysis