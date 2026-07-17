# Password Security Analyzer

A clean, interactive web application built with Python and Streamlit designed to evaluate password complexity, calculate mathematical information entropy, and perform privacy-preserving data breach verification.

## Features
- **Entropy Calculation:** Computes the bits of entropy based on the size of the character pool utilized in the input.
- **Crack Time Estimation:** Provides a realistic estimation of brute-force attack resilience assuming a high-speed offline attack profile (100 Billion guesses/second).
- **Secure Breach Verification:** Integrates with the Have I Been Pwned API implementing the K-Anonymity protocol to verify if the password has been leaked in past public breaches without exposing the plain-text password over the network.
- **Actionable Security Guidance:** Generates deterministic compliance recommendations regarding length, character mixing, casing, numbers, and symbols.

## Built With
- **Python 3.x**
- **Streamlit** (Web UI Framework)
- **Requests** (HTTP Library for secure API queries)

## Getting Started

### Prerequisites
Ensure Python is installed, then install the required dependencies:
```bash
pip install streamlit requests