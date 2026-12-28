# Defending against CAPEC · Meta (61 attack categories)

## CAPEC-112 — Brute Force
In this attack, some asset (information, functionality, identity, etc.) is protected by a finite secret value. The attacker attempts to gain access to this asset by using trial-and-error to exhaustively explore all the possible secret values in the hope of finding the secret (or a value that is functionally equivalent) that will unlock the asset.

**Defenses:**
- Select a provably large secret space for selection of the secret. Provably large means that the procedure by which the secret is selected does not have artifacts that significantly reduce the size of the total secret space.
- Use a secret space that is well known and with no known patterns that may reduce functional size.
- Do not provide the means for an attacker to determine success independently. This forces the attacker to check their guesses against an external authority, which can slow the attack and warn the defender. This mitigation may not be possible if testing material must appear externally, such as with a…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, hashid, john

## CAPEC-113 — Interface Manipulation
An adversary manipulates the use or processing of an interface (e.g. Application Programming Interface (API) or System-on-Chip (SoC)) resulting in an adverse impact upon the security of the system implementing the interface. This can allow the adversary to bypass access control and/or execute functionality not intended by the interface implementation, possibly compromising the system which integra…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-114 — Authentication Abuse
An attacker obtains unauthorized access to an application, service or device either through knowledge of the inherent weaknesses of an authentication mechanism, or by exploiting a flaw in the authentication scheme's implementation. In such an attack an authentication mechanism is functioning but a carefully controlled sequence of events causes the mechanism to grant access to the attacker.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-115 — Authentication Bypass
An attacker gains access to application, service, or device with the privileges of an authorized or privileged user by evading or circumventing an authentication mechanism. The attacker is therefore able to access protected data without authentication ever having taken place.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-116 — Excavation
An adversary actively probes the target in a manner that is designed to solicit information that could be leveraged for malicious purposes.

**Defenses:**
- Minimize error/response output to only what is necessary for functional use or corrective language.
- Remove potentially sensitive information that is not necessary for the application's functionality.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-117 — Interception
An adversary monitors data streams to or from the target for information gathering purposes. This attack may be undertaken to solely gather sensitive information or to support a further attack against the target. This attack pattern can involve sniffing network traffic as well as other types of data streams (e.g. radio). The adversary can attempt to initiate the establishment of a data stream or p…

**Defenses:**
- Leverage encryption to encode the transmission of data thus making it accessible only to authorized parties.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, arp-scan

## CAPEC-122 — Privilege Abuse
An adversary is able to exploit features of the target that should be reserved for privileged users or administrators but are exposed to use by lower or non-privileged accounts. Access to sensitive information and functionality must be controlled to ensure that only authorized users are able to access these resources.

**Defenses:**
- Configure account privileges such privileged/administrator functionality is not exposed to non-privileged/lower accounts.

**Related Spectranox tools (detect / investigate / authorized test):** lynis, ufw

## CAPEC-123 — Buffer Manipulation
An adversary manipulates an application's interaction with a buffer in an attempt to read or modify data they shouldn't have access to. Buffer attacks are distinguished in that it is the buffer space itself that is the target of the attack rather than any code responsible for interpreting the content of the buffer. In virtually all buffer attacks the content that is placed in the buffer is immater…

**Defenses:**
- To help protect an application from buffer manipulation attacks, a number of potential mitigations can be leveraged. Before starting the development of the application, consider using a code language (e.g., Java) or compiler that limits the ability of developers to act beyond the bounds of a buffer.…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, foremost, yara

## CAPEC-124 — Shared Resource Manipulation
An adversary exploits a resource shared between multiple applications, an application pool or hardware pin multiplexing to affect behavior. Resources may be shared between multiple applications or between multiple threads of a single application. Resource sharing is usually accomplished through mutual access to a single memory location or multiplexed hardware pins. If an adversary can manipulate t…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, foremost, yara

## CAPEC-125 — Flooding
An adversary consumes the resources of a target by rapidly engaging in a large number of interactions with the target. This type of attack generally exposes a weakness in rate limiting or flow. When successful this attack prevents legitimate users from accessing the service and can cause the target to crash. This attack differs from resource depletion through leaks or allocations in that the latte…

**Defenses:**
- Ensure that protocols have specific limits of scale configured.
- Specify expectations for capabilities and dictate which behaviors are acceptable when resource allocation reaches limits.
- Uniformly throttle all requests in order to make it more difficult to consume resources more quickly than they can again be freed.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-129 — Pointer Manipulation
This attack pattern involves an adversary manipulating a pointer within a target application resulting in the application accessing an unintended memory location. This can result in the crashing of the application or, for certain pointer values, access to data that would not normally be possible or the execution of arbitrary code. Since pointers are simply integer variables, Integer Attacks may of…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, foremost, yara

## CAPEC-130 — Excessive Allocation
An adversary causes the target to allocate excessive resources to servicing the attackers' request, thereby reducing the resources available for legitimate services and degrading or denying services. Usually, this attack focuses on memory allocation, but any finite resource on the target could be the attacked, including bandwidth, processing cycles, or other resources. This attack does not attempt…

**Defenses:**
- Limit the amount of resources that are accessible to unprivileged users.
- Assume all input is malicious. Consider all potentially relevant properties when validating input.
- Consider uniformly throttling all requests in order to make it more difficult to consume resources more quickly than they can again be freed.
- Use resource-limiting settings, if possible.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-131 — Resource Leak Exposure
An adversary utilizes a resource leak on the target to deplete the quantity of the resource available to service legitimate requests.

**Defenses:**
- If possible, leverage coding language(s) that do not allow this weakness to occur (e.g., Java, Ruby, and Python all perform automatic garbage collection that releases memory for objects that have been deallocated).
- Memory should always be allocated/freed using matching functions (e.g., malloc/free, new/delete, etc.)
- Implement best practices with respect to memory management, including the freeing of all allocated resources at all exit points and ensuring consistency with how and where memory is freed in a function.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-137 — Parameter Injection
An adversary manipulates the content of request parameters for the purpose of undermining the security of the target. Some parameter encodings use text characters as separators. For example, parameters in a HTTP GET message are encoded as name-value pairs separated by an ampersand (&). If an attacker can supply text strings that are used to fill in these parameters, then they can inject special ch…

**Defenses:**
- Implement an audit log written to a separate host. In the event of a compromise, the audit log may be able to provide evidence and details of the compromise.
- Treat all user input as untrusted data that must be validated before use.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, nikto, gobuster

## CAPEC-148 — Content Spoofing
An adversary modifies content to make it contain something other than what the original content producer intended while keeping the apparent source of the content unchanged. The term content spoofing is most often used to describe modification of web pages hosted by a target to display the adversary's content instead of the owner's content. However, any content can be spoofed, including the conten…

**Related Spectranox tools (detect / investigate / authorized test):** arp-scan, netdiscover, nmap, masscan, fping

## CAPEC-151 — Identity Spoofing
Identity Spoofing refers to the action of assuming (i.e., taking on) the identity of some other entity (human or non-human) and then using that identity to accomplish a goal. An adversary may craft messages that appear to come from a different principle or use stolen / spoofed authentication credentials.

**Defenses:**
- Employ robust authentication processes (e.g., multi-factor authentication).

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-153 — Input Data Manipulation
An attacker exploits a weakness in input validation by controlling the format, structure, and composition of data to an input-processing interface. By supplying input of a non-standard or unexpected form an attacker can adversely impact the security of the target.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-154 — Resource Location Spoofing
An adversary deceives an application or user and convinces them to request a resource from an unintended location. By spoofing the location, the adversary can cause an alternate resource to be used, often one that the adversary controls and can be used to help them achieve their malicious goals.

**Defenses:**
- Monitor network activity to detect any anomalous or unauthorized communication exchanges.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-161 — Infrastructure Manipulation
An attacker exploits characteristics of the infrastructure of a network entity in order to perpetrate attacks or information gathering on network objects or effect a change in the ordinary information flow between network objects. Most often, this involves manipulation of the routing of network messages so, instead of arriving at their proper destination, they are directed towards an entity of the…

**Related Spectranox tools (detect / investigate / authorized test):** arp-scan, netdiscover, nmap, masscan, fping

## CAPEC-165 — File Manipulation
An attacker modifies file contents or attributes (such as extensions or names) of files in a manner to cause incorrect processing by an application. Attackers use this class of attacks to cause applications to enter unstable states, overwrite or expose sensitive information, and even execute arbitrary code with the application's privileges. This class of attacks differs from attacks on configurati…

**Related Spectranox tools (detect / investigate / authorized test):** lynis, ufw

## CAPEC-169 — Footprinting
An adversary engages in probing and exploration activities to identify constituents and properties of the target.

**Defenses:**
- Keep patches up to date by installing weekly or daily if possible.
- Shut down unnecessary services/ports.
- Change default passwords by choosing strong passwords.
- Curtail unexpected input.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-173 — Action Spoofing
An adversary is able to disguise one action for another and therefore trick a user into initiating one type of action when they intend to initiate a different action. For example, a user might be led to believe that clicking a button will submit a query, but in fact it downloads software. Adversaries may perform this attack through social means, such as by simply convincing a victim to perform the…

**Defenses:**
- Avoid interacting with suspicious sites or clicking suspicious links.
- An organization should provide regular, robust cybersecurity training to its employees.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-175 — Code Inclusion
An adversary exploits a weakness on the target to force arbitrary code to be retrieved locally or from a remote location and executed. This differs from code injection in that code injection involves the direct inclusion of code while code inclusion involves the addition or replacement of a reference to a code file, which is subsequently loaded by the target and used as part of the code of some ap…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, nikto, gobuster

## CAPEC-176 — Configuration/Environment Manipulation
An attacker manipulates files or settings external to a target application which affect the behavior of that application. For example, many applications use external configuration files and libraries - modification of these entities or otherwise affecting the application's ability to use them would constitute a configuration/environment manipulation attack.

**Related Spectranox tools (detect / investigate / authorized test):** lynis, ufw

## CAPEC-184 — Software Integrity Attack
An attacker initiates a series of events designed to cause a user, program, server, or device to perform actions which undermine the integrity of software code, device data structures, or device firmware, achieving the modification of the target's integrity to achieve an insecure state.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-188 — Reverse Engineering
An adversary discovers the structure, function, and composition of an object, resource, or system by using a variety of analysis techniques to effectively determine how the analyzed entity was constructed or operates. The goal of reverse engineering is often to duplicate the function, or a part of the function, of an object in order to duplicate or back engineer some aspect of its functioning. Rev…

**Defenses:**
- Employ code obfuscation techniques to prevent the adversary from reverse engineering the targeted entity.

**Related Spectranox tools (detect / investigate / authorized test):** ghidra, radare2, gdb

## CAPEC-192 — Protocol Analysis
An adversary engages in activities to decipher and/or decode protocol information for a network or application communication protocol used for transmitting information between interconnected nodes or systems on a packet-switched data network. While this type of analysis involves the analysis of a networking protocol inherently, it does not require the presence of an actual or physical network.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, arp-scan

## CAPEC-21 — Exploitation of Trusted Identifiers
An adversary guesses, obtains, or rides a trusted identifier (e.g. session ID, resource ID, cookie, etc.) to perform authorized actions under the guise of an authenticated user or service.

**Defenses:**
- Design: utilize strong federated identity such as SAML to encrypt and sign identity tokens in transit.
- Implementation: Use industry standards session key generation mechanisms that utilize high amount of entropy to generate the session key. Many standard web and application servers will perform this task on your behalf.
- Implementation: If the identifier is used for authentication, such as in the so-called single sign on use cases, then ensure that it is protected at the same level of assurance as authentication tokens.
- Implementation: If the web or application server supports it, then encrypting and/or signing the identifier (such as cookie) can protect the ID if intercepted.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-212 — Functionality Misuse
An adversary leverages a legitimate capability of an application in such a way as to achieve a negative technical impact. The system functionality is not altered or modified but used in a way that was not intended. This is often accomplished through the overuse of a specific functionality or by leveraging functionality with design flaws that enables the adversary to gain access to unauthorized, se…

**Defenses:**
- Perform comprehensive threat modeling, a process of identifying, evaluating, and mitigating potential threats to the application. This effort can help reveal potentially obscure application functionality that can be manipulated for malicious purposes.
- When implementing security features, consider how they can be misused and compromised.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-216 — Communication Channel Manipulation
An adversary manipulates a setting or parameter on communications channel in order to compromise its security. This can result in information exposure, insertion/removal of information from the communications stream, and/or potentially system compromise.

**Defenses:**
- Encrypt all sensitive communications using properly-configured cryptography.
- Design the communication system such that it associates proper authentication/authorization with each channel/message.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-22 — Exploiting Trust in Client
An attack of this type exploits vulnerabilities in client/server communication channel authentication and data integrity. It leverages the implicit trust a server places in the client, or more importantly, that which the server believes is the client. An attacker executes this type of attack by communicating directly with the server where the server believes it is communicating only with a valid c…

**Defenses:**
- Design: Ensure that client process and/or message is authenticated so that anonymous communications and/or messages are not accepted by the system.
- Design: Do not rely on client validation or encoding for security purposes.
- Design: Utilize digital signatures to increase authentication assurance.
- Design: Utilize two factor authentication to increase authentication assurance.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-224 — Fingerprinting
An adversary compares output from a target system to known indicators that uniquely identify specific details about the target. Most commonly, fingerprinting is done to determine operating system and application versions. Fingerprinting can be done passively as well as actively. Fingerprinting by itself is not usually detrimental to the target. However, the information gathered through fingerprint…

**Defenses:**
- While some information is shared by systems automatically based on standards and protocols, remove potentially sensitive information that is not necessary for the application's functionality as much as possible.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-227 — Sustained Client Engagement
An adversary attempts to deny legitimate users access to a resource by continually engaging a specific resource in an attempt to keep the resource tied up as long as possible. The adversary's primary goal is not to crash or flood the target, which would alert defenders; rather it is to repeatedly perform actions or abuse algorithmic flaws such that a given resource is tied up and not available to…

**Defenses:**
- Potential mitigations include requiring a unique login for each resource request, constraining local unprivileged access by disallowing simultaneous engagements of the resource, or limiting access to the resource to one access per IP address. In such scenarios, the adversary would have to increase e…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-233 — Privilege Escalation
An adversary exploits a weakness enabling them to elevate their privilege and perform an action that they are not supposed to be authorized to perform.

**Related Spectranox tools (detect / investigate / authorized test):** lynis, ufw

## CAPEC-240 — Resource Injection
An adversary exploits weaknesses in input validation by manipulating resource identifiers enabling the unintended modification or specification of a resource.

**Defenses:**
- Ensure all input content that is delivered to client is sanitized against an acceptable content specification.
- Perform input validation for all content.
- Enforce regular patching of software.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, nikto, gobuster

## CAPEC-242 — Code Injection
An adversary exploits a weakness in input validation on the target to inject new code into that which is currently executing. This differs from code inclusion in that code inclusion involves the addition or replacement of a reference to a code file, which is subsequently loaded by the target and used as part of the code of some application.

**Defenses:**
- Utilize strict type, character, and encoding enforcement
- Ensure all input content that is delivered to client is sanitized against an acceptable content specification.
- Perform input validation for all content.
- Enforce regular patching of software.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, nikto, gobuster

## CAPEC-248 — Command Injection
An adversary looking to execute a command of their choosing, injects new items into an existing command thus modifying interpretation away from what was intended. Commands in this context are often standalone strings that are interpreted by a downstream component and cause specific responses. This type of attack is possible when untrusted values are used to build these command strings. Weaknesses…

**Defenses:**
- All user-controllable input should be validated and filtered for potentially unwanted characters. Using an allowlist for input is desired, but if use of a denylist approach is necessary, then focusing on command related terms and delimiters is necessary.
- Input should be encoded prior to use in commands to make sure command related characters are not treated as part of the command. For example, quotation characters may need to be encoded so that the application does not treat the quotation as a delimiter.
- Input should be parameterized, or restricted to data sections of a command, thus removing the chance that the input will be treated as part of the command itself.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, nikto, gobuster

## CAPEC-25 — Forced Deadlock
The adversary triggers and exploits a deadlock condition in the target software to cause a denial of service. A deadlock can occur when two or more competing actions are waiting for each other to finish, and thus neither ever does. Deadlock conditions can be difficult to detect.

**Defenses:**
- Use known algorithm to avoid deadlock condition (for instance non-blocking synchronization algorithms).
- For competing actions, use well-known libraries which implement synchronization.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-26 — Leveraging Race Conditions
The adversary targets a race condition occurring when multiple processes access and manipulate the same resource concurrently, and the outcome of the execution depends on the particular order in which the access takes place. The adversary can leverage a race condition by running the race, modifying the resource and modifying the normal execution flow. For instance, a race condition can occur while…

**Defenses:**
- Use safe libraries to access resources such as files.
- Be aware that improper use of access function calls such as chown(), tempfile(), chmod(), etc. can cause a race condition.
- Use synchronization to control the flow of execution.
- Use static analysis tools to find race conditions.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-272 — Protocol Manipulation
An adversary subverts a communications protocol to perform an attack. This type of attack can allow an adversary to impersonate others, discover sensitive information, control the outcome of a session, or perform other attacks. This type of attack targets invalid assumptions that may be inherent in implementers of the protocol, incorrect implementations of the protocol, or vulnerabilities in the p…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-28 — Fuzzing
In this attack pattern, the adversary leverages fuzzing to try to identify weaknesses in the system. Fuzzing is a software security and functionality testing method that feeds randomly constructed input to the system and looks for an indication that a failure in response to that input has occurred. Fuzzing treats the system as a black box and is totally free from any preconceptions or assumptions…

**Defenses:**
- Test to ensure that the software behaves as per specification and that there are no unintended side effects. Ensure that no assumptions about the validity of data are made.
- Use fuzz testing during the software QA process to uncover any surprises, uncover any assumptions or unexpected behavior.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-390 — Bypassing Physical Security
Facilities often used layered models for physical security such as traditional locks, Electronic-based card entry systems, coupled with physical alarms. Hardware security mechanisms range from the use of computer case and cable locks as well as RFID tags for tracking computer assets. This layered approach makes it difficult for random physical security breaches to go unnoticed, but is less effecti…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-410 — Information Elicitation
An adversary engages an individual using any combination of social engineering methods for the purpose of extracting information. Accurate contextual and environmental queues, such as knowing important information about the target company or individual can greatly increase the success of the attack and the quality of information gathered. Authentic mimicry combined with detailed knowledge increase…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-416 — Manipulate Human Behavior
An adversary exploits inherent human psychological predisposition to influence a targeted individual or group to solicit information or manipulate the target into performing an action that serves the adversary's interests. Many interpersonal social engineering techniques do not involve outright deception, although they can; many are subtle ways of manipulating a target to remove barriers, make the…

**Defenses:**
- An organization should provide regular, robust cybersecurity training to its employees to prevent successful social engineering attacks.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-438 — Modification During Manufacture
An attacker modifies a technology, product, or component during a stage in its manufacture for the purpose of carrying out an attack against some entity involved in the supply chain lifecycle. There are an almost limitless number of ways an attacker can modify a technology when they are involved in its manufacture, as the attacker has potential inroads to the software composition, hardware design…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-439 — Manipulation During Distribution
An attacker undermines the integrity of a product, software, or technology at some stage of the distribution channel. The core threat of modification or manipulation during distribution arise from the many stages of distribution, as a product may traverse multiple suppliers and integrators as the final asset is delivered. Components and services provided from a manufacturer to a supplier may be ta…

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-440 — Hardware Integrity Attack
An adversary exploits a weakness in the system maintenance process and causes a change to be made to a technology, product, component, or sub-component or a new one installed during its deployed use at the victim location for the purpose of carrying out an attack.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-441 — Malicious Logic Insertion
An adversary installs or adds malicious logic (also known as malware) into a seemingly benign component of a fielded system. This logic is often hidden from the user of the system and works behind the scenes to achieve negative impacts. With the proliferation of mass digital storage and inexpensive multimedia devices, Bluetooth and 802.11 support, new attack vectors for spreading malware are emerg…

**Related Spectranox tools (detect / investigate / authorized test):** ghidra, radare2, gdb, airmon-ng, airodump-ng

## CAPEC-507 — Physical Theft
An adversary gains physical access to a system or device through theft of the item. Possession of a system or device enables a number of unique attacks to be executed and often provides the adversary with an extended timeframe for which to perform an attack. Most protections put in place to secure sensitive information can be defeated when an adversary has physical access and enough time.

**Defenses:**
- To mitigate this type of attack, physical security techniques such as locks doors, alarms, and monitoring of targets should be implemented.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-548 — Contaminate Resource
An adversary contaminates organizational information systems (including devices and networks) by causing them to handle information of a classification/sensitivity for which they have not been authorized. When this happens, the contaminated information system, device, or network must be brought offline to investigate and mitigate the data spill, which denies availability of the system until the in…

**Defenses:**
- Properly safeguard classified/sensitive data. This includes training cleared individuals to ensure they are handling and disposing of this data properly, as well as ensuring systems only handle information of the classification level they are designed for.
- Design systems with redundancy in mind. This could mean creating backing servers that could be switched over to in the event that a server has to be taken down for investigation.
- Have a planned and efficient response plan to limit the amount of time a system is offline while the contamination is investigated.

**Related Spectranox tools (detect / investigate / authorized test):** arp-scan, netdiscover, nmap, masscan, fping

## CAPEC-549 — Local Execution of Code
An adversary installs and executes malicious code on the target system in an effort to achieve a negative technical impact. Examples include rootkits, ransomware, spyware, adware, and others.

**Defenses:**
- Employ robust cybersecurity training for all employees.
- Implement system antivirus software that scans all attachments before opening them.
- Regularly patch all software.
- Execute all suspicious files in a sandbox environment.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-554 — Functionality Bypass
An adversary attacks a system by bypassing some or all functionality intended to protect it. Often, a system user will think that protection is in place, but the functionality behind those protections has been disabled by the adversary.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-560 — Use of Known Domain Credentials
An adversary guesses or obtains (i.e. steals or purchases) legitimate credentials (e.g. userID/password) to achieve authentication and to perform authorized actions under the guise of an authenticated user or service.

**Defenses:**
- Leverage multi-factor authentication for all authentication services and prior to granting an entity access to the domain network.
- Create a strong password policy and ensure that your system enforces this policy.
- Ensure users are not reusing username/password combinations for multiple systems, applications, or services.
- Do not reuse local administrator account credentials across systems.

**Related Spectranox tools (detect / investigate / authorized test):** dnsrecon, dnsenum, fierce, dig, whois

## CAPEC-586 — Object Injection
An adversary attempts to exploit an application by injecting additional, malicious content during its processing of serialized objects. Developers leverage serialization in order to convert data or state into a static, binary format for saving to disk or transferring over a network. These objects are then deserialized when needed to recover the data/state. By injecting a malformed object into a vu…

**Defenses:**
- Implementation: Validate object before deserialization process
- Design: Limit which types can be deserialized.
- Implementation: Avoid having unnecessary types or gadgets available that can be leveraged for malicious ends. Use an allowlist of acceptable classes.
- Implementation: Keep session state on the server, when possible.

**Related Spectranox tools (detect / investigate / authorized test):** arp-scan, netdiscover, nmap, masscan, fping

## CAPEC-594 — Traffic Injection
An adversary injects traffic into the target's network connection. The adversary is therefore able to degrade or disrupt the connection, and potentially modify the content. This is not a flooding attack, as the adversary is not focusing on exhausting resources. Instead, the adversary is crafting a specific input to affect the system in a particular way.

**Related Spectranox tools (detect / investigate / authorized test):** wireshark, tshark, tcpdump, p0f, arp-scan

## CAPEC-607 — Obstruction
An attacker obstructs the interactions between system components. By interrupting or disabling these interactions, an adversary can often force the system into a degraded state or cause the system to stop working as intended. This can cause the system components to be unavailable until the obstruction mitigated.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-624 — Hardware Fault Injection
The adversary uses disruptive signals or events, or alters the physical environment a device operates in, to cause faulty behavior in electronic devices. This can include electromagnetic pulses, laser pulses, clock glitches, ambient temperature extremes, and more. When performed in a controlled manner on devices performing cryptographic operations, this faulty behavior can be exploited to derive s…

**Defenses:**
- Implement robust physical security countermeasures and monitoring.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings, nikto, gobuster

## CAPEC-690 — Metadata Spoofing
An adversary alters the metadata of a resource (e.g., file, directory, repository, etc.) to present a malicious resource as legitimate/credible.

**Defenses:**
- Validate metadata of resources such as authors, timestamps, and statistics.
- Confirm the pedigree of open source packages and ensure the code being downloaded does not originate from another source.
- Even if the metadata is properly checked and a user believes it to be legitimate, there may still be a chance that they've been duped. Therefore, leverage automated testing techniques to determine where malicious areas of the code may exist.

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings

## CAPEC-699 — Eavesdropping on a Monitor
An Adversary can eavesdrop on the content of an external monitor through the air without modifying any cable or installing software, just capturing this signal emitted by the cable or video port, with this the attacker will be able to impact the confidentiality of the data without being detected by traditional security tools

**Defenses:**
- Enhance: Increase the number of electromagnetic shield layers in the display ports and cables to contain or reduce the intensity of the leaked signal.
- Implement: Use a protocol that encrypts the video signal; in case the signal is intercepted the signal is protected by the encryption.
- Design: Lock away the video cables, making it difficult for the attacker to access the cables and place the antenna near them (If the distance condition between the antenna and display port/cable is not satisfied, the attack will not be possible).
- Implement: Use wireless technologies to connect to external display devices.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-74 — Manipulating State
The adversary modifies state information maintained by the target software or causes a state transition in hardware. If successful, the target will use this tainted state and execute in an unintended manner. State management is an important function within a software application. User state maintained by the application can include usernames, payment information, browsing history as well as applic…

**Defenses:**
- Do not rely solely on user-controllable locations, such as cookies or URL parameters, to maintain user state.
- Avoid sensitive information, such as usernames or authentication and authorization information, in user-controllable locations.
- Sensitive information that is part of the user state must be appropriately protected to ensure confidentiality and integrity at each request.
- All possible states must be handled by hardware finite state machines.

**Related Spectranox tools (detect / investigate / authorized test):** enum4linux, enum4linux-ng, smbclient, smbmap, nxc

## CAPEC-94 — Adversary in the Middle (AiTM)
An adversary targets the communication between two components (typically client and server), in order to alter or obtain data from transactions. A general approach entails the adversary placing themself within the communication channel between the two components.

**Defenses:**
- Ensure Public Keys are signed by a Certificate Authority
- Encrypt communications using cryptography (e.g., SSL/TLS)
- Use Strong mutual authentication to always fully authenticate both ends of any communications channel.
- Exchange public keys using a secure channel

**Related Spectranox tools (detect / investigate / authorized test):** binwalk, exiftool, strings
