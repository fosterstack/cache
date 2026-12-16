# FIPS 140-3

FIPS 140-3 validated cryptography, independent of the host you run the FosterStack Cache FIPS container on ([CMVP certificate #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581)). CMVP is the US and Canadian government program that tests cryptographic modules.

The FIPS image is free today. When our paid plans open, new FIPS images will be part of the Compliance plan. The FIPS images already published stay available to pull; like any older release, they are not updated.

The host does not matter because every key starts from random bits, and the build's Go Cryptographic Module v1.26.0 <!-- pinned: upstream -->takes them from its own entropy source, which is validated too, under its own NIST entropy certificate ([#E318](https://csrc.nist.gov/projects/cryptographic-module-validation-program/entropy-validations/certificate/318)). It does not depend on your host's kernel for them, so your host needs no FIPS mode.

We build the module unmodified, the way its [Security Policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf) says to, and the Security Policy lists Linux on x86-64, ARMv8 and ARMv9 as vendor-affirmed operating environments. Our images are Linux on those processors. When the module is operated in approved mode, our images are "FIPS 140-3 Inside, Certificate #5581". The image turns FIPS mode on by default and does not force approved-only use: the module is in approved mode while the calls made use approved services (Security Policy, section 2.4).

The validation covers the cryptographic module. It does not cover FosterStack Cache as a whole.

## Check it yourself

The `-fips` build reports its status in the startup log, with default runtime settings:

```
"fips140":"active (Go validated module ..., CMVP cert ...)"
```

The dots stand for the module version and the certificate number. On `/statusz` the same text is in `fips140_note`, next to `"fips140":true`. With default runtime settings, a standard build reports `"fips140":"off"` at startup and `"fips140":false` on `/statusz`. If FIPS mode is forced on in a standard build (`GODEBUG=fips140=on`), the note says it is not the validated-module build.

- [Certificate #5581](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581) at NIST.
- [Security Policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf): Table 4 lists the vendor-affirmed operating environments, including Linux 3.10 and later on x86-64, ARMv8 and ARMv9.
- [Go's FIPS 140-3 page](https://go.dev/doc/security/fips140).

## Questions

**Our operating system is not in the Security Policy's tested list. Is the module still validated there?**
Under the CMVP's porting rules, the vendor or the user may affirm that an unmodified software module remains validated on any general-purpose platform that runs a listed or compatible operating system (CMVP Management Manual, section 7.9, "Vendor or User Affirmation of Modules"). The Security Policy (Table 4) affirms Linux on x86-64, ARMv8 and ARMv9, and our images are Linux on those processors.
