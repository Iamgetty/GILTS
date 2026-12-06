# R003 — Touch Attribution and Device Interaction Evidence

**Status:** Preliminary research baseline; complete source review pending.

## Research question
What can a device establish when it detects touch, handling or interaction, and what additional evidence is needed to associate that event with a particular person?

## Proposed component
TAE — Touch Attribution Engine. The engine should distinguish an interaction event from attribution of the human actor.

## Evidence levels
1. **Touch event:** A sensor reports contact or a touchscreen event.
2. **Handling event:** Instrumentation reports movement, pickup, orientation or proximity.
3. **Authenticated session:** A device reports that a permitted authentication method unlocked or authorized a session.
4. **Person attribution:** A separate, validated process supports an association with an enrolled person, with stated confidence and limitations.

These levels must never be collapsed into one claim.

## Constraints
A normal phone touchscreen does not identify every human who touches it. Touch sensing may detect contact but not biological identity. Biometric authentication is conditional on supported hardware, enrollment, liveness controls and device implementation. A logged-in session does not prove that the account holder performed every action.

## Proposed event record
Event ID; device attestation; sensor type; event timestamp; event type; session state; authentication result; source integrity; confidence; consent/authority basis; retention expiry.

## Safety
The initial prototype uses synthetic events only. It must not provide covert monitoring or instructions for bypassing device protections.

## Experiment plan
Simulate touch, pickup, authenticated unlock, shared-device use, session handoff, sensor failure and spoofed event records. Measure how often the engine correctly labels evidence level and refuses unsupported person attribution.

## Open question
Can a standardized, privacy-preserving device attestation report interaction provenance without exposing unrelated user activity?
