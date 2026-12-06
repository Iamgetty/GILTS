from . import ContinuityChain, CheckpointGuard, create_checkpoint, verify_checkpoint


def main() -> None:
    chain = ContinuityChain.new_demo()
    chain.append("identity_enrolled", {"subject": "SYNTHETIC-001"})
    chain.append("credential_rotated", {"credential_version": 2})
    chain.append("device_changed", {"device": "SIMULATED-DEVICE-B"})

    result = chain.verify(chain.public_key_bytes)
    checkpoint = create_checkpoint(chain)
    checkpoint_valid = verify_checkpoint(checkpoint, chain.public_key_bytes)
    guard = CheckpointGuard()
    decision = guard.observe(checkpoint, extension_verified=result.valid)

    print("GILTS CPIE-001 synthetic prototype")
    print(f"Records: {result.checked_records}")
    print(f"Chain valid: {result.valid}")
    print(f"Checkpoint signature valid: {checkpoint_valid}")
    print(f"Checkpoint guard: {decision.status}")
    if result.error:
        print(f"Verification error: {result.error}")


if __name__ == "__main__":
    main()
