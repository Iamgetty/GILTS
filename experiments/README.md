# GILTS experiments

All experiments use synthetic data. Record software version, commit SHA, machine details, parameters, repetitions and raw output before interpreting results.

## CPIE transition benchmark
Run:
```bash
python experiments/continuity_benchmark.py
```
Default target: 10,000 transitions. The script measures append and full-chain verification time. Results are environment-dependent and must not be generalized from one run.

Do not put real DNA, real location histories, phone numbers, voice recordings or personal identifiers in experiment fixtures.
