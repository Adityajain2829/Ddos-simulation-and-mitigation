# DDoS Attack Simulation & Mitigation

**Author:** Aditya Jain  
**Context:** Educational cybersecurity project  
**Language:** Python 3  
**Dependencies:** Python standard library only

## Overview

This project demonstrates a defensive rate-limiting workflow using a small HTTP server bound to **localhost (127.0.0.1:8765)**. A traffic generator sends normal-looking and high-rate simulated requests to that local server. Requests carry an X-Sim-IP header so the demo can represent multiple simulated source addresses from one machine.

The program uses a sliding time window to count requests per simulated source. A source that exceeds the configured threshold is added to an in-memory block list and subsequent requests from it receive HTTP **429 Too Many Requests**.

**This is a local educational simulation. It does not send traffic to external hosts or perform a real distributed denial-of-service attack.**

## How it works

1. Starts an HTTP server on 127.0.0.1:8765.
2. Runs a baseline phase with two simulated normal users.
3. Runs a second phase with normal-user traffic and two high-rate simulated sources.
4. Records request timestamps in a sliding window for each simulated source.
5. Blocks a source when it exceeds the configured request threshold.
6. Prints a final summary showing the sources observed and their block status.

## Configuration

The current source defines these values near the top of ddos_attack_simulation_and_mitigation.py:

| Setting | Current value |
|---|---:|
| Host | 127.0.0.1 |
| Port | 8765 |
| Rate-limit window | 5 seconds |
| Threshold | 10 requests per source per window |
| Attack simulation phase | 12 seconds |

A source is blocked after it makes **more than 10 requests within the 5-second window**. The block list is in memory and lasts for the lifetime of this program run; the current implementation does not implement timed unblocking.

## Requirements

- Python 3.8 or newer
- No third-party packages

## Run

From the repository directory:

~~~bash
python ddos_attack_simulation_and_mitigation.py
~~~

On systems where the Python 3 launcher is required:

~~~bash
python3 ddos_attack_simulation_and_mitigation.py
~~~

The program prints the local server address, baseline and simulation phases, rate-limit alerts, and a mitigation summary.

## Concepts demonstrated

- HTTP request handling with Python's standard library
- Sliding-window rate limiting
- Per-source request accounting
- In-memory blocking
- HTTP 429 response handling
- Threads and simulated concurrent request sources

## Limitations

- All traffic is generated locally by the program.
- The X-Sim-IP header is a demonstration mechanism, not a trustworthy way to identify clients in a production service.
- The implementation uses an in-memory block list; state is lost when the program exits.
- This is not a production-grade DDoS protection system and has not been benchmarked against real distributed traffic.

## Safety

Use this project only as a local educational demonstration. Do not modify it to generate traffic against systems or networks without explicit authorization.
