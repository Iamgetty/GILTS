from .engine import ContinuityChain


def main() -> None:
    chain = ContinuityChain.new_demo()
    chain.append("identity_enrolled", {"subject": "SYNTHETIC-001"})
    chain.append("credential_rotated", {"credential_version": 2})
    chain.append("device_changed", {"device": "SIMULATED-DEVICE-B"})
    result = chain.verify()
    print("GILTS continuity prototype")
    print(f"Records: {result.checked_records}")
    print(f"Chain valid: {result.valid}")
    if result.error:
        print(f"Verification error: {result.error}")


if __name__ == "__main__":
    main()
