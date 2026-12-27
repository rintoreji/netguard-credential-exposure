# NetGuard – Network Traffic Analysis and Credential Sniffing Detection Using Wireshark

NetGuard is an undergraduate cybersecurity project for PBCST604. It uses Wireshark to demonstrate how HTTP and FTP expose dummy credentials and to examine encrypted traffic over HTTPS, SFTP, and SSH. A Flask dashboard uses TShark to analyze saved captures and report potential credential exposure without showing captured passwords or tokens.

## Objectives

- Demonstrate cleartext credential exposure (CWE-319) in controlled HTTP and FTP sessions.
- Compare those captures with HTTPS, SFTP, and SSH traffic using Wireshark.
- Automate offline packet classification and report potential credential exposure without displaying credential values.

## Tools and Technologies

| Tool or stack | Role |
| --- | --- |
| Oracle VirtualBox, Ubuntu Desktop, Parrot OS | Run the isolated server and capture client. |
| Wireshark and TShark | Inspect packets manually and analyze saved captures from the dashboard. |
| Python, Flask, HTML, CSS, JavaScript | Run the web application and render the login and analysis pages. |
| vsftpd, OpenSSL, OpenSSH, curl | Provide the FTP baseline, generate the HTTPS certificate, support SSH-based access and transfer, and initiate FTP test connections. |

## System architecture

The lab runs in Oracle VirtualBox. Ubuntu serves the application and network services, Parrot OS generates and captures test traffic, and Windows runs offline analysis.

| System | Host-only address | Role |
| --- | --- | --- |
| Windows host | `192.168.56.1` | Deploys the application over SCP and runs NetGuard with TShark 5.0.1. |
| Ubuntu Desktop | `192.168.56.101` | Runs Flask, vsftpd, and OpenSSH. |
| Parrot OS Security Edition | `192.168.56.102` | Runs Firefox, curl, and OpenSSH clients and captures the lab traffic in Wireshark. |

```text
                       VirtualBox host-only network
        Windows (192.168.56.1) ── SCP source ──> Ubuntu (192.168.56.101)
              ^                                       ^
              |                                       | test connections
              +── saved PCAPNG over SCP ─── Parrot OS (192.168.56.102)
              |
        Local NetGuard dashboard → TShark → counts, endpoints, and findings
```

## Project Structure

| Path | Purpose |
| --- | --- |
| `app.py` | Flask startup, login, session handling, and dashboard routes. |
| `capture_analysis.py` | Capture validation, TShark processing, and packet summaries. |
| `templates/` and `static/` | HTML views, stylesheet, and password visibility toggle. |
| `requirements.txt` | Python dependency for running the application. |
| `tests/` | Automated tests for authentication, upload safeguards, and analysis. |

## Setup and deployment

### VirtualBox network

Create the Ubuntu Desktop VM and import the Parrot OS appliance. On **both VMs**, set **Adapter 1** to **NAT** for package downloads and **Adapter 2** to **Host-only Adapter**, using the same host-only network. After installing packages and Python dependencies, disable NAT on both VMs and leave Adapter 2 connected. Keep NAT disabled during the plaintext experiments.

Verify the host-only IPs in both guests, then ping Ubuntu from Parrot. Parrot's capture interface is `enp0s8`.

```bash
# On both VMs
hostname -I
ip -br addr

# On Parrot OS
ping -c 4 192.168.56.101
```

### Ubuntu and Parrot OS

On **Ubuntu**, install the packages and enable SSH for deployment.

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv openssl openssh-server vsftpd -y
sudo systemctl enable --now ssh
sudo systemctl is-active ssh
```

On **Parrot OS**, verify the capture and FTP tools. For non-root capture access, run the package configuration command, select **Yes** when asked whether non-superusers may capture packets, then add your account to the `wireshark` group and reboot. [Wireshark capture permissions](https://wiki.wireshark.org/CaptureSetup/CapturePrivileges)

```bash
wireshark --version
curl --version
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark "$USER"
sudo reboot
```

After rebooting, open Wireshark and select `enp0s8`.

### Deploy the website to Ubuntu

From **Windows PowerShell**, connect using your Ubuntu account. Replace `ubuntu_user` with your Ubuntu username and confirm the server's SSH fingerprint if prompted.

```powershell
ssh ubuntu_user@192.168.56.101
```

In the Ubuntu shell, create the destination directory, then return to PowerShell.

```bash
mkdir -p ~/NetGuard
exit
```

Copy the source from **Windows PowerShell**.

```powershell
cd "$HOME\Desktop\NetGuard"
scp -r app.py capture_analysis.py templates static requirements.txt ubuntu_user@192.168.56.101:~/NetGuard/
```

On **Ubuntu**, create the virtual environment and install Flask. The HTTP and HTTPS experiment sections provide the matching startup commands.

```bash
cd ~/NetGuard
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### Run the dashboard on Windows

Install Python 3 and select **TShark** in the Windows Wireshark installer. The lab used **TShark 5.0.1**. Npcap is optional for offline analysis. You can also start the installer using the WinGet command below. If the installer reports a missing Visual C++ runtime, use the redistributable for your Wireshark build's architecture. [Wireshark downloads](https://www.wireshark.org/download.html) · [Windows installation guide](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html) · [Microsoft runtime downloads](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist)

```powershell
# Optional alternative to running the downloaded installer
winget install --id WiresharkFoundation.Wireshark --exact --interactive

# Verify the standard installation
& "C:\Program Files\Wireshark\tshark.exe" --version
```

NetGuard looks for TShark on PATH, then in the standard Windows Wireshark directory. For a custom install, add its directory to PATH before starting the application.

```powershell
$env:Path = "C:\path\to\Wireshark;$env:Path"
tshark --version
```

From Windows PowerShell, set up and run NetGuard.

```powershell
cd "$HOME\Desktop\NetGuard"
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Enter a dummy password when prompted. Open [http://127.0.0.1:8080](http://127.0.0.1:8080), sign in as `student`, select **Traffic analysis**, and upload a saved capture. Run without `--lab` when analyzing captures. That flag binds the website to Ubuntu's host-only address and disables uploads.

## Practical experiments

Capture on Parrot's `enp0s8` interface. Start a fresh Wireshark capture before each client action, stop it afterward, and then apply the display filter. Save each capture locally under the filename listed below. The consolidated results table gives the verified packet counts for all five runs.

### 1. HTTP traffic analysis

On **Ubuntu**, start NetGuard on the host-only address and enter a dummy password.

```bash
cd ~/NetGuard
.venv/bin/python app.py --lab
```

On **Parrot**, start the capture, open [http://192.168.56.101:8080](http://192.168.56.101:8080) in Firefox, sign in as `student`, and stop the capture.

```wireshark
http && ip.addr == 192.168.56.101
```

In packet **105**, expand the `POST /login` request and **HTML Form URL Encoded** details. The username, password, and CSRF token were readable. NetGuard flagged **one** matching login submission. Save the capture as `http_baseline.pcapng`.

### 2. FTP traffic analysis

On **Ubuntu**, create the dummy FTP account and edit the vsftpd configuration.

```bash
sudo adduser ftpstudent
sudo nano /etc/vsftpd.conf
```

Set each option once to allow local authentication, disable anonymous access, and bind the service to the host-only address. [Ubuntu vsftpd configuration reference](https://manpages.ubuntu.com/manpages/jammy/man5/vsftpd.conf.5.html)

```ini
listen=YES
listen_ipv6=NO
anonymous_enable=NO
local_enable=YES
listen_address=192.168.56.101
```

```bash
sudo systemctl enable --now vsftpd
sudo systemctl restart vsftpd
sudo systemctl is-active vsftpd
```

On **Parrot**, start the capture, connect with curl, and enter the dummy password when prompted. Stop the capture after the login.

```bash
curl -u ftpstudent ftp://192.168.56.101/
```

```wireshark
ftp && ip.addr == 192.168.56.101
```

Packet **68** contained `USER`, packet **70** requested a password, packet **71** contained the plaintext `PASS` command, and packet **73** reported `230 Login successful`. NetGuard flagged **six** packets matching `USER` or `PASS`. This counts authentication command packets, not distinct passwords. Save as `ftp_baseline.pcapng`. The saved capture was reopened in Windows Wireshark and verified to contain **100 packets**.

### 3. HTTPS traffic analysis

On **Ubuntu**, stop the HTTP server with Ctrl+C. Generate the lab certificate for the host-only IP and start NetGuard in HTTPS mode.

```bash
cd ~/NetGuard
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 7 -keyout lab.key -out lab.crt -subj '/CN=192.168.56.101' -addext 'subjectAltName=IP:192.168.56.101'
.venv/bin/python app.py --lab --https
```

Keep `lab.key` on Ubuntu. On **Parrot**, start the capture and visit [https://192.168.56.101:8443](https://192.168.56.101:8443). Verify the self-signed certificate against the Ubuntu lab certificate before accepting it. Sign in as `student` and stop the capture.

```wireshark
tls && ip.addr == 192.168.56.101
```

Inspect the Client Hello, Server Hello, and Application Data. The connection used **TLS 1.3**. Packet **148** contained an encrypted application data record of **777 bytes**. No readable credentials were observed in that payload. Save as `https_secure.pcapng`.

### 4. SFTP traffic analysis

On **Ubuntu**, disable FTP and verify that SSH is active.

```bash
sudo systemctl disable --now vsftpd
sudo systemctl is-active ssh
```

On **Parrot**, start the capture and connect. Verify the SSH host fingerprint if prompted, then authenticate as the dummy account.

```bash
sftp ftpstudent@192.168.56.101
```

At the SFTP prompt, check the remote directory and exit.

```text
ls
pwd
exit
```

```wireshark
ssh && ip.addr == 192.168.56.101
```

Wireshark showed encrypted SSHv2 traffic in both directions. NetGuard classifies SFTP as SSH because it uses the same transport. The experiment verified directory access. Save as `sftp_secure.pcapng`. [OpenSSH SFTP manual](https://man.openbsd.org/sftp)

### 5. SSH traffic analysis

On **Parrot**, start the capture, connect to Ubuntu, and verify the SSH host fingerprint if prompted. Run the listed commands in the remote shell and exit.

```bash
ssh ftpstudent@192.168.56.101
```

```bash
whoami
hostname
pwd
ls
exit
```

```wireshark
ssh && ip.addr == 192.168.56.101
```

The capture showed SSHv2 identification in packets **4 and 6**, key exchange initialization in **8 and 10**, key exchange in **11 and 12**, and the new keys message in **14**. Encrypted SSH traffic began at packet **16** in the inspected session. Save as `ssh_secure.pcapng`.

### Transfer the captures to Windows

Start SSH on **Parrot** for the transfer. From **Windows PowerShell**, copy the captures to a folder outside the repository. Substitute your Parrot username and the directory where the files were saved.

```bash
sudo systemctl start ssh
sudo systemctl is-active ssh
```

```powershell
mkdir "$HOME\Desktop\NetGuard-Evidence"
scp "parrot_user@192.168.56.102:/home/parrot_user/*.pcapng" "$HOME\Desktop\NetGuard-Evidence"
```

## Vulnerability analysis

**CWE-319 — Cleartext Transmission of Sensitive Information** applies when sensitive data travels without encryption. The HTTP form body and FTP control connection exposed authentication data to anyone able to observe those packets. An attacker who obtained real credentials this way could use them for unauthorized access. [MITRE CWE-319](https://cwe.mitre.org/data/definitions/319.html)

NetGuard's server-side scrypt hash protects the stored password representation. It cannot protect a password that the browser sends over HTTP before hashing occurs. HTTPS uses TLS to protect web traffic. SFTP and SSH protect file access and remote sessions through the SSH transport.

## Dashboard implementation and safeguards

The application uses Python, Flask, HTML, CSS, and a small JavaScript password toggle. The login system keeps a salted scrypt hash in memory and tracks authentication using signed session cookies with HttpOnly and SameSite=Lax. HTTPS adds the Secure flag. Login, logout, and upload forms use session-bound CSRF tokens.

- **Access and validation.** The upload route requires a signed-in session, a local host value, and a loopback connection. It is disabled in `--lab` mode. NetGuard accepts PCAP and PCAPNG uploads up to **20 MiB** and checks that the extension and capture header match.
- **Offline processing.** NetGuard creates a temporary copy and invokes TShark with a **20-second timeout per invocation**. The first pass extracts protocol layers and IPv4 or IPv6 endpoints. A second pass counts potential exposure indicators by checking for a plaintext `POST /login` request or FTP `USER` and `PASS` commands. Temporary files are cleaned up after success or failure.
- **Results.** Python assigns each packet to HTTP, FTP, TLS, SSH, or Other. The dashboard displays the analyzed filename, protocol totals, and up to **25** directional IP pairs. HTTP and FTP findings recommend HTTPS or SFTP. TLS and SSH findings show their observed packet counts. Captured passwords, session tokens, FTP command arguments, and raw payloads stay out of the results.

## Experimental results and validation

NetGuard reproduced the recorded totals when it reanalyzed all five saved captures on Windows with TShark 5.0.1.

| Experiment | Port | Total packets | Insecure | Encrypted protocol | Other | Finding |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| HTTP | 8080 | 150 | 24 | 0 | 126 | Potential credential exposure |
| FTP | 21 | 100 | 37 | 0 | 63 | Potential credential exposure |
| HTTPS | 8443 | 188 | 0 | 81 | 107 | TLS communication detected |
| SFTP | 22 | 82 | 0 | 40 | 42 | SSH communication detected |
| SSH | 22 | 1767 | 0 | 1673 | 94 | SSH communication detected |
| **Total** | | **2287** | **61** | **1794** | **432** | |

TLS and SSH counts include handshake packets. **Other** covers frames outside the tracked protocol categories and carries no security verdict. These numbers describe the captured traffic, not protocol performance.

A fresh check with the Wireshark display filters in TShark matched the dashboard counts for HTTP, FTP, SFTP, and SSH. The HTTPS display filter matched **82 frames**, while NetGuard classified **81 TLS packets**. Frame **79** matched the filter but its reported protocol stack contained no TLS layer, so NetGuard counted it as **Other**.

All **21 automated tests passed** on Windows. The suite covers login, session protection, localhost restrictions, upload validation and limits, cleanup, and credential suppression. TShark integration tests exercise generated PCAP and PCAPNG captures.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Security and Ethical Considerations

- All experiments were conducted on my personal computer using Ubuntu and Parrot OS virtual machines.
- I confined the experiments to a VirtualBox host-only network and disabled NAT on both virtual machines before testing HTTP and FTP.
- I used dummy accounts so that the experiments did not expose real login credentials.
- I kept raw packet captures and private keys on my computer and outside the GitHub repository.
- The dashboard reports potential credential exposure without displaying captured passwords or session tokens.
- Any screenshots shared for the project should have passwords, cookies, and session tokens redacted.

## Conclusion

The HTTP and FTP captures showed that dummy credentials were readable in transit. The HTTPS login, SFTP directory access, and SSH remote session showed encrypted communication. These results show why credentials need protection during transmission even when an application hashes passwords on the server.

NetGuard used TShark to reproduce the recorded packet totals for all five captures and report potential credential exposure without displaying passwords or session tokens. Wireshark provided the evidence at the packet level, and the dashboard made the results easier to compare. Together, they show why HTTPS, SFTP, and SSH are better choices for login, file access, and remote administration.
