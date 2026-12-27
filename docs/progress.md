# NetGuard progress

| Phase | Status |
|---|---|
| 1. Login website | Verified locally on Windows and deployed to Ubuntu for the lab experiments. |
| 2. Insecure baseline and Wireshark | HTTP and FTP capture results documented in the README. |
| 3. Secure retest | HTTPS, SFTP directory access, and SSH capture results documented in the README. |
| 4. Analysis dashboard | Implemented and verified locally on Windows with synthetic captures. |

## Simplified Phase 1 verification

- All seven tests passed with `python -m unittest discover -s tests -v`. `pip check` reported no dependency issues.
- Live Windows loopback checks passed in HTTP and HTTPS modes for static files, login, protected dashboard access, and logout. The HTTPS client validated the temporary OpenSSL certificate.
- The original implementation is preserved in local Git at `5acfcc5`.

## Dashboard verification

- The automated tests exercised PCAP and PCAPNG imports with TShark 5.0.1, packet counts, IPv4 and IPv6 endpoints, warnings, upload limits, localhost checks, temporary file cleanup, and suppression of synthetic credentials and tokens.
- Chrome verified sign-in and PCAPNG upload on Windows at desktop and mobile widths. A separate live HTTPS check verified certificate validation, sign-in, and access to the analysis page.
- The dashboard test captures were generated for verification. The README's practical VM results come from the recorded experiments.
