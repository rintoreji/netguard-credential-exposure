# NetGuard repository guidance

- Work on the approved phase and verify it before marking it complete.
- Keep application code modular, readable, and approachable for a student.
- Use local Git. Commit tested milestones and never add dummy passwords, secret keys, private keys, or lab captures.
- Run Windows checks locally. Changes to VirtualBox, guest operating systems, or service configuration require separate user approval.
- Keep all experiments in the authorized host-only lab. Disable NAT on both guests before plaintext experiments and capture only the project's own lab traffic.
- Run `python -m unittest discover -s tests -v` from the repository root.
