# Android Key Attestation chains from real devices

Certificate chains (PEM, the key's certificate first, the device's copy of the root last) that
`auth/androidattest_test.go` (`TestAndroidAttestRealChains`, the fuzz seeds) verifies against the
built-in Google roots.

**Source:** [android/keyattestation](https://github.com/android/keyattestation), Google's Kotlin
verification library, directory `testdata/`, at commit `32cdbd817c68e3a3d24066f679154633db088000`.

**Licence:** Apache License 2.0, a copy of which is in [LICENSE](LICENSE). The files are unchanged
except for their names and line endings (LF):

| File here | File there | What it is |
|---|---|---|
| `caiman-sdk36-tee-ec-rkp.pem` | `testdata/caiman/sdk36/TEE_EC_RKP.pem` | Pixel 9 Pro, TEE, remotely provisioned, the RSA root, locked and verified |
| `caiman-sdk36-sb-ec-rkp.pem` | `testdata/caiman/sdk36/SB_EC_RKP.pem` | Pixel 9 Pro, StrongBox, remotely provisioned, locked and verified |
| `tegu-sdk36-tee-ec-2026-root.pem` | `testdata/tegu/sdk36/TEE_EC_2026_ROOT.pem` | a preproduction Pixel 9a, TEE, under the EC root that signs from 2026-02-01, locked and verified |
| `blueline-sdk28-tee-ec-factory.pem` | `testdata/blueline/sdk28/TEE_EC_NONE.pem` | Pixel 3, TEE, a factory-provisioned key, under the 2016 copy of the RSA root; the bootloader unlocked |
| `tokay-sdk37-tee-mldsa-rkp.pem` | `testdata/tokay/sdk37/TEE_MLDSA_RKP.pem` | Pixel 9, an ML-DSA key in the TEE, the EC root; the bootloader unlocked |
| `xperia10iii-sdk33-tee-ec-factory.pem` | `testdata/sony-xperia10-iii/sdk33/TEE_EC.pem` | Sony Xperia 10 III, TEE, a factory-provisioned key whose attestation key certificate is marked `CA:FALSE`, locked and verified; expired 2026-05-24 |
| `marlin-sdk29-software.pem` | `testdata/marlin/sdk29/TEE_EC_NONE.pem` | Pixel XL, an attestation by Android's software root, not Google's |
| `invalid-malformed-rot-device-locked.pem` | `testdata/invalid/malformed_rot_device_locked.pem` | a chain whose root of trust encodes `deviceLocked` in a way DER does not allow |
