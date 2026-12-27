# The CLI registers its own HMA device

The `pfarm` CLI registers a separate device under the HMA license, using a random fingerprint that it generates once and keeps. The desktop app derives its fingerprint from the machine id; repeating that formula on the same machine would make both programs one device. Refreshing credentials rotates that device's password and renewing a token spends its single-use refresh token, so each program would invalidate what the other had stored.

## Considered Options

- **Reuse the app's machine-derived fingerprint**: spends no extra device slot, rejected because of the conflict above.
- **Derive a different fingerprint from the machine id**: survives losing the state directory, rejected because cloned servers can share a machine id and would collide in the same way.

## Consequences

- Each CLI installation uses one device slot of the license.
- Deleting the CLI's state directory loses the fingerprint, so the next login uses another slot.
