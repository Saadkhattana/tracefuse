# TRACEFUSE-Lite

Trace-correlated static and dynamic binary analysis for x86-64 Linux ELF binaries.
COAL semester project, Air University Islamabad.

## Pipeline
Static (PyELFTools + Capstone) -> Dynamic (GDB stepi trace) -> Correlate (address match) -> HTML report + Streamlit GUI

## Setup
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    sudo apt install gdb gcc

## Usage
    bash build_tests.sh
    python3 tracefuse.py tests/test4_overflow --stdin output/attack.txt --label attack
    python3 fuzz.py tests/test4_overflow
    python3 summarize_all.py
    streamlit run app.py

Test binaries are compiled with:
`gcc -O0 -g -no-pie -fno-pie -fcf-protection=none -fno-stack-protector`

## Limitations
No PIE support; heuristic hijack detection (ASCII ratio); single-threaded targets only.

Author: Muhammad Saad (2503792), Supervisor: Sir Moeez Javed
