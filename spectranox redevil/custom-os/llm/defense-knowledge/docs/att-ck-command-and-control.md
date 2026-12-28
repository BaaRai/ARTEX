# Defending against ATT&CK · Command And Control (41 attack categories)

## T1001 — Data Obfuscation
Adversaries may obfuscate command and control traffic to make it more difficult to detect. Command and control (C2) communications are hidden (but not necessarily encrypted) in an attempt to make the content more difficult to discover or decipher and to make the communication less conspicuous and hide commands from being seen. This encompasses many methods, such as adding junk data to protocol tra…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1001.001 — Junk Data
Adversaries may add junk data to protocols used for command and control to make detection more difficult. By adding random or meaningless data to the protocols used for command and control, adversaries can prevent trivial methods for decoding, deciphering, or otherwise analyzing the traffic. Examples may include appending/prepending data with junk characters or writing junk characters between sign…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1001.002 — Steganography
Adversaries may use steganographic techniques to hide command and control traffic to make detection efforts more difficult. Steganographic techniques can be used to hide data in digital messages that are transferred between systems. This hidden information can be used for command and control of compromised systems. In some cases, the passing of files embedded using steganography, such as image or…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1001.003 — Protocol or Service Impersonation
Adversaries may impersonate legitimate protocols or web service traffic to disguise command and control activity and thwart analysis efforts. By impersonating legitimate protocols or web services, adversaries can make their command and control traffic blend in with legitimate network traffic. Adversaries may impersonate a fake SSL/TLS handshake to make it look like subsequent traffic is SSL/TLS en…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1008 — Fallback Channels
Adversaries may use fallback or alternate communication channels if the primary channel is compromised or inaccessible in order to maintain reliable command and control and to avoid data transfer thresholds.

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1071 — Application Layer Protocol
Adversaries may communicate using OSI application layer protocols to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Adversaries may utilize many different protocols, including those used for web browsing, transferring files, el…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1071.001 — Web Protocols
Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Protocols such as HTTP/S and WebSocket that carry web traffic may be very common in env…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1071.002 — File Transfer Protocols
Adversaries may communicate using application layer protocols associated with transferring files to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Protocols such as SMB, FTP, FTPS, and TFTP that transfer files may be very commo…

**Defenses:**
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1071.003 — Mail Protocols
Adversaries may communicate using application layer protocols associated with electronic mail delivery to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Protocols such as SMTP/S, POP3/S, and IMAP that carry electronic mail may…

**Defenses:**
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1071.004 — DNS
Adversaries may communicate using the Domain Name System (DNS) application layer protocol to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. The DNS protocol serves an administrative function in computer networking and thus may…

**Defenses:**
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1071.005 — Publish/Subscribe Protocols
Adversaries may communicate using publish/subscribe (pub/sub) application layer protocols to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Protocols such as MQTT , XMPP , AMQP , and STOMP use a publish/subscribe design, with m…

**Defenses:**
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1090 — Proxy
Adversaries may use a connection proxy to direct network traffic between systems or act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure. Many tools exist that enable traffic redirection through proxies or port redirection, including [HTRAN](https://attack.mitre.org/software/S0040), ZXProxy, and ZXPortMap. Adversaries…

**Defenses:**
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- SSL/TLS Inspection: SSL/TLS inspection involves decrypting encrypted network traffic to examine its content for signs of malicious activity. This capability is crucial for detecting threats that use encryption to evade detection, such as phishing, malware, or data exfiltration. After inspection, the…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1090.001 — Internal Proxy
Adversaries may use an internal proxy to direct command and control traffic between two or more systems in a compromised environment. Many tools exist that enable traffic redirection through proxies or port redirection, including [HTRAN](https://attack.mitre.org/software/S0040), ZXProxy, and ZXPortMap. Adversaries use internal proxies to manage command and control communications inside a compromis…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1090.002 — External Proxy
Adversaries may use an external proxy to act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure. Many tools exist that enable traffic redirection through proxies or port redirection, including [HTRAN](https://attack.mitre.org/software/S0040), ZXProxy, and ZXPortMap. Adversaries use these types of proxies to manage comma…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1090.003 — Multi-hop Proxy
Adversaries may chain together multiple proxies to disguise the source of malicious traffic. Typically, a defender will be able to identify the last proxy traffic traversed before it enters their network; the defender may or may not be able to identify any previous proxies before the last-hop proxy. This technique makes identifying the original source of the malicious traffic even more difficult b…

**Defenses:**
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1090.004 — Domain Fronting
Adversaries may take advantage of routing schemes in Content Delivery Networks (CDNs) and other services which host multiple domains to obfuscate the intended destination of HTTPS traffic or traffic tunneled through HTTPS. Domain fronting involves using different domain names in the SNI field of the TLS header and the Host field of the HTTP header. If both domains are served from the same CDN, the…

**Defenses:**
- SSL/TLS Inspection: SSL/TLS inspection involves decrypting encrypted network traffic to examine its content for signs of malicious activity. This capability is crucial for detecting threats that use encryption to evade detection, such as phishing, malware, or data exfiltration. After inspection, the…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1092 — Communication Through Removable Media
Adversaries can perform command and control between compromised hosts on potentially disconnected networks using removable media to transfer commands from system to system. Both systems would need to be compromised, with the likelihood that an Internet-connected system was compromised first and the second through lateral movement by [Replication Through Removable Media](https://attack.mitre.org/te…

**Defenses:**
- Disable or Remove Feature or Program: Disable or remove unnecessary and potentially vulnerable software, features, or services to reduce the attack surface and prevent abuse by adversaries. This involves identifying software or features that are no longer needed or that could be exploited and ensuri…
- Operating System Configuration: Operating System Configuration involves adjusting system settings and hardening the default configurations of an operating system (OS) to mitigate adversary exploitation and prevent abuse of system functionality. Proper OS configurations address security vulnerabiliti…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1095 — Non-Application Layer Protocol
Adversaries may use an OSI non-application layer protocol for communication between host and C2 server or among infected hosts within a network. The list of possible protocols is extensive. Specific examples include use of network layer protocols, such as the Internet Control Message Protocol (ICMP), transport layer protocols, such as the User Datagram Protocol (UDP), session layer protocols, such…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- Audit: Auditing is the process of recording activity and systematically reviewing and analyzing the activity and system configurations. The primary purpose of auditing is to detect anomalies and identify potential threats or weaknesses in the environment. Proper auditing configurations can also help…
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Network Segmentation: Network segmentation involves dividing a network into smaller, isolated segments to control and limit the flow of traffic between devices, systems, and applications. By segmenting networks, organizations can reduce the attack surface, restrict lateral movement by adversaries, a…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1102 — Web Service
Adversaries may use an existing, legitimate external Web service as a means for relaying data to/from a compromised system. Popular websites, cloud services, and social media acting as a mechanism for C2 may give a significant amount of cover due to the likelihood that hosts within a network are already communicating with them prior to a compromise. Using common services, such as those offered by…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- Restrict Web-Based Content: Restricting web-based content involves enforcing policies and technologies that limit access to potentially malicious websites, unsafe downloads, and unauthorized browser behaviors. This can include URL filtering, download restrictions, script blocking, and extension cont…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1102.001 — Dead Drop Resolver
Adversaries may use an existing, legitimate external Web service to host information that points to additional command and control (C2) infrastructure. Adversaries may post content, known as a dead drop resolver, on Web services with embedded (and often obfuscated/encoded) domains or IP addresses. Once infected, victims will reach out to and be redirected by these resolvers. Popular websites and s…

**Defenses:**
- Restrict Web-Based Content: Restricting web-based content involves enforcing policies and technologies that limit access to potentially malicious websites, unsafe downloads, and unauthorized browser behaviors. This can include URL filtering, download restrictions, script blocking, and extension cont…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1102.002 — Bidirectional Communication
Adversaries may use an existing, legitimate external Web service as a means for sending commands to and receiving output from a compromised system over the Web service channel. Compromised systems may leverage popular websites and social media to host command and control (C2) instructions. Those infected systems can then send the output from those commands back over that Web service channel. The r…

**Defenses:**
- Restrict Web-Based Content: Restricting web-based content involves enforcing policies and technologies that limit access to potentially malicious websites, unsafe downloads, and unauthorized browser behaviors. This can include URL filtering, download restrictions, script blocking, and extension cont…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1102.003 — One-Way Communication
Adversaries may use an existing, legitimate external Web service as a means for sending commands to a compromised system without receiving return output over the Web service channel. Compromised systems may leverage popular websites and social media to host command and control (C2) instructions. Those infected systems may opt to send the output from those commands back over a different C2 channel,…

**Defenses:**
- Restrict Web-Based Content: Restricting web-based content involves enforcing policies and technologies that limit access to potentially malicious websites, unsafe downloads, and unauthorized browser behaviors. This can include URL filtering, download restrictions, script blocking, and extension cont…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1104 — Multi-Stage Channels
Adversaries may create multiple stages for command and control that are employed under different conditions or for certain functions. Use of multiple stages may obfuscate the command and control channel to make detection more difficult. Remote access tools will call back to the first-stage command and control server for instructions. The first stage may have automated capabilities to collect basic…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1105 — Ingress Tool Transfer
Adversaries may transfer tools or other files from an external system into a compromised environment. Tools or files may be copied from an external adversary-controlled system to the victim network through the command and control channel or through alternate protocols such as [ftp](https://attack.mitre.org/software/S0095). Once present, adversaries may also transfer/spread tools between victim dev…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1132 — Data Encoding
Adversaries may encode data to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a standard data encoding system. Use of data encoding may adhere to existing protocol specifications and includes use of ASCII, Unicode, Base64, MIME, or other binary-to-text and character encoding systems. Some data encoding systems may…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1132.001 — Standard Encoding
Adversaries may encode data with a standard data encoding system to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a standard data encoding system that adheres to existing protocol specifications. Common data encoding schemes include ASCII, Unicode, hexadecimal, Base64, and MIME. Some data encoding systems may als…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1132.002 — Non-Standard Encoding
Adversaries may encode data with a non-standard data encoding system to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a non-standard data encoding system that diverges from existing protocol specifications. Non-standard data encoding schemes may be based on or related to standard data encoding schemes, such as a…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1219 — Remote Access Tools
An adversary may use legitimate remote access tools to establish an interactive command and control channel within a network. Remote access tools create a session between two trusted hosts through a graphical interface, a command line interaction, a protocol tunnel via development or management software, or hardware-level access such as KVM (Keyboard, Video, Mouse) over IP solutions. Desktop suppo…

**Defenses:**
- Execution Prevention: Prevent the execution of unauthorized or malicious code on systems by implementing application control, script blocking, and other execution prevention mechanisms. This ensures that only trusted and authorized code is executed, reducing the risk of malware and unauthorized acti…
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Limit Hardware Installation: Prevent unauthorized users or groups from installing or using hardware, such as external drives, peripheral devices, or unapproved internal hardware components, by enforcing hardware usage policies and technical controls. This includes disabling USB ports, restricting dr…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1219.001 — IDE Tunneling
Adversaries may abuse Integrated Development Environment (IDE) software with remote development features to establish an interactive command and control channel on target systems within a network. IDE tunneling combines SSH, port forwarding, file sharing, and debugging into a single secure connection, letting developers work on remote systems as if they were local. Unlike SSH and port forwarding,…

**Defenses:**
- Execution Prevention: Prevent the execution of unauthorized or malicious code on systems by implementing application control, script blocking, and other execution prevention mechanisms. This ensures that only trusted and authorized code is executed, reducing the risk of malware and unauthorized acti…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1219.002 — Remote Desktop Software
An adversary may use legitimate desktop support software to establish an interactive command and control channel to target systems within networks. Desktop support software provides a graphical interface for remotely controlling another computer, transmitting the display output, keyboard input, and mouse control between devices using various protocols. Desktop support software tools, such as `VNC`…

**Defenses:**
- Disable or Remove Feature or Program: Disable or remove unnecessary and potentially vulnerable software, features, or services to reduce the attack surface and prevent abuse by adversaries. This involves identifying software or features that are no longer needed or that could be exploited and ensuri…
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Execution Prevention: Prevent the execution of unauthorized or malicious code on systems by implementing application control, script blocking, and other execution prevention mechanisms. This ensures that only trusted and authorized code is executed, reducing the risk of malware and unauthorized acti…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1219.003 — Remote Access Hardware
An adversary may use legitimate remote access hardware to establish an interactive command and control channel to target systems within networks. These services, including IP-based keyboard, video, or mouse (KVM) devices such as TinyPilot and PiKVM, are commonly used as legitimate tools and may be allowed by peripheral device policies within a target environment. Remote access hardware may be phys…

**Defenses:**
- Limit Hardware Installation: Prevent unauthorized users or groups from installing or using hardware, such as external drives, peripheral devices, or unapproved internal hardware components, by enforcing hardware usage policies and technical controls. This includes disabling USB ports, restricting dr…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1568 — Dynamic Resolution
Adversaries may dynamically establish connections to command and control infrastructure to evade common detections and remediations. This may be achieved by using malware that shares a common algorithm with the infrastructure the adversary uses to receive the malware's communications. These calculations can be used to dynamically adjust parameters such as the domain name, IP address, or port numbe…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- Restrict Web-Based Content: Restricting web-based content involves enforcing policies and technologies that limit access to potentially malicious websites, unsafe downloads, and unauthorized browser behaviors. This can include URL filtering, download restrictions, script blocking, and extension cont…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1568.001 — Fast Flux DNS
Adversaries may use Fast Flux DNS to hide a command and control channel behind an array of rapidly changing IP addresses linked to a single domain resolution. This technique uses a fully qualified domain name, with multiple IP addresses assigned to it which are swapped with high frequency, using a combination of round robin IP addressing and short Time-To-Live (TTL) for a DNS resource record. The…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1568.002 — Domain Generation Algorithms
Adversaries may make use of Domain Generation Algorithms (DGAs) to dynamically identify a destination domain for command and control traffic rather than relying on a list of static IP addresses or domains. This has the advantage of making it much harder for defenders to block, track, or take over the command and control channel, as there potentially could be thousands of domains that malware can c…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- Restrict Web-Based Content: Restricting web-based content involves enforcing policies and technologies that limit access to potentially malicious websites, unsafe downloads, and unauthorized browser behaviors. This can include URL filtering, download restrictions, script blocking, and extension cont…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1568.003 — DNS Calculation
Adversaries may perform calculations on addresses returned in DNS results to determine which port and IP address to use for command and control, rather than relying on a predetermined port number or the actual returned IP address. An IP and/or port number calculation can be used to bypass egress filtering on a C2 channel. One implementation of [DNS Calculation](https://attack.mitre.org/techniques/…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1571 — Non-Standard Port
Adversaries may communicate using a protocol and port pairing that are typically not associated (for example, HTTPS over port 8088 or port 587 as opposed to the traditional port 443). Adversaries may make changes to the standard port used by a protocol to bypass filtering or muddle analysis/parsing of network data. Adversaries may also make changes to victim systems to abuse non-standard ports. Fo…

**Defenses:**
- Network Segmentation: Network segmentation involves dividing a network into smaller, isolated segments to control and limit the flow of traffic between devices, systems, and applications. By segmenting networks, organizations can reduce the attack surface, restrict lateral movement by adversaries, a…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1572 — Protocol Tunneling
Adversaries may tunnel network communications to and from a victim system within a separate protocol to avoid detection/network filtering and/or enable access to otherwise unreachable systems. Tunneling involves explicitly encapsulating a protocol within another. This behavior may conceal malicious traffic by blending in with existing traffic and/or provide an outer layer of encryption (similar to…

**Defenses:**
- Filter Network Traffic: Employ network appliances and endpoint software to filter ingress, egress, and lateral network traffic. This includes protocol-based filtering, enforcing firewall rules, and blocking or restricting traffic based on predefined conditions to limit adversary movement and data ex…
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1573 — Encrypted Channel
Adversaries may employ an encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Despite the use of a secure algorithm, these implementations may be vulnerable to reverse engineering if secret keys are encoded and/or generated within malware samples/configuration files.

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- SSL/TLS Inspection: SSL/TLS inspection involves decrypting encrypted network traffic to examine its content for signs of malicious activity. This capability is crucial for detecting threats that use encryption to evade detection, such as phishing, malware, or data exfiltration. After inspection, the…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1573.001 — Symmetric Cryptography
Adversaries may employ a known symmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Symmetric encryption algorithms use the same key for plaintext encryption and ciphertext decryption. Common symmetric encryption algorithms include AES, DES, 3DES, Blowfish, and RC4.

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1573.002 — Asymmetric Cryptography
Adversaries may employ a known asymmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Asymmetric cryptography, also known as public key cryptography, uses a keypair per party: one public that can be freely distributed, and one private. Due to how the keys are generated, the sender encrypts data wi…

**Defenses:**
- Network Intrusion Prevention: Use intrusion detection signatures to block traffic at network boundaries.
- SSL/TLS Inspection: SSL/TLS inspection involves decrypting encrypted network traffic to examine its content for signs of malicious activity. This capability is crucial for detecting threats that use encryption to evade detection, such as phishing, malware, or data exfiltration. After inspection, the…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss

## T1665 — Hide Infrastructure
Adversaries may manipulate network traffic in order to hide and evade detection of their C2 infrastructure. This can be accomplished by identifying and filtering traffic from defensive tools, masking malicious domains to obfuscate the true destination from both automated scanning tools and security researchers, and otherwise hiding malicious artifacts to delay discovery and prolong the effectivene…

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, ss
