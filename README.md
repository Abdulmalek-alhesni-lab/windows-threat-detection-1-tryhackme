# Windows Threat Detection – TryHackMe
<img width="601" height="600" alt="image" src="https://github.com/user-attachments/assets/e701932e-0c80-42c4-9e3f-0a58a779d925" />

Climbing into the top 6% on TryHackMe requires tackling realistic SOC scenarios, and the **Windows Threat Detection** room is a perfect example of what daily threat hunting looks like.

In this room, we step into the shoes of a SOC analyst investigating a series of breaches involving exposed RDP, phishing attachments, and infected USB drives. Instead of relying on fancy automated tools, we get our hands dirty with raw Windows Event Viewer and Sysmon logs.

Here is my complete write-up and methodology for tracking down the threat actors in this environment.

---

## Task 1: Intro to Initial Access

Before diving into the logs, it is crucial to understand how threat actors actually get through the front door. This is known in the cybersecurity world as **Initial Access**.

In this room, TryHackMe breaks Initial Access down into two main categories:

1. **Exposed Services:** Putting a Windows server directly on the internet (like opening HTTP, SMTP, or RDP ports) introduces massive risk. Automated bots scan for these open ports 24/7, looking for weak passwords or unpatched vulnerabilities to exploit.
2. **User-Driven Methods:** If a machine isn’t directly exposed to the internet, attackers need the user’s help. This involves tricking employees into clicking malicious links, downloading phishing attachments, or plugging in infected “found” USB drives.

Understanding these vectors through the lens of the MITRE ATT&CK framework is the first step in defending against them.

### Questions & Answers:

**Q: Which MITRE technique ID describes Initial Access via a vulnerable mail server?**

> ***Answer: T1190** Explanation: T1190 (Exploit Public-Facing Application) covers adversaries targeting internet-facing services, which heavily includes exploiting vulnerabilities in mail servers like Microsoft Exchange.*

**Q: Which Initial Access method relies on a user opening a malicious email attachment?**

> ***Answer: Phoshing***

---

## Task 3: Initial Access via RDP

Remote Desktop Protocol (RDP) is a daily necessity for IT administrators, but when exposed directly to the internet, it becomes a massive liability. In the cybersecurity community, exposed RDP is so frequently abused that defenders jokingly refer to it as the “Ransomware Deployment Protocol.”

In this scenario, an IT admin temporarily opened RDP to work from home over the weekend. Bots immediately picked up on the open port, and we were tasked with investigating the resulting breach using the `RDP-Security.evtx` and Sysmon logs.

### Investigating the Attack

**Q: Which user seems to be most actively brute-forced by botnets?**

> ***Answer: Administrator** (Note to author: replace with your exact flag if different!) Methodology: To find this, I opened the Security logs and filtered for **Event ID 4625 (Failed Logon)**. Threat actors use automated scripts to spam common credentials. Scanning the logs revealed hundreds of rapid-fire failed attempts targeting the default admin account.*

- `[Insert Screenshot of Event Viewer showing the 4625 filter and the targeted Account Name]`

**Q: Which IP managed to breach the host via RDP (Logon Type 10)?**

> ***Answer: 203.205.34.107** Methodology: A brute-force attack is noisy, but we need to know if they actually succeeded. I changed my Event Viewer filter to **Event ID 4624 (Successful Logon)** and specifically looked for **Logon Type 10**, which indicates an interactive remote desktop session. Checking the “Network Information” section of that event gave me the exact source IP of the attacker.*

**Q: Can you get the real Workstation Name (hostname) of the threat actor?**

> ***Answer: DESKTOP-QNBC4UU** Methodology: This is where log analysis gets tricky. Sometimes the “Workstation Name” field in the 4624 log just mirrors the victim’s local server name. When that happens, you have to pivot. I copied the **Logon ID** from the successful 4624 event and switched over to the **Sysmon** logs. By searching Sysmon for that specific Logon ID and filtering for **Event ID 1 (Process Creation)**, I could see the exact commands the attacker ran via RDP which carelessy exposed their true machine hostname!*

---

## Task 4: Initial Access via Phishing

Even with the best firewalls in place, if users have internet access, phishing remains one of the deadliest Initial Access vectors. Threat actors rely heavily on social engineering, but they also abuse built-in Windows features to make their payloads look harmless.

In this task, we looked at two specific techniques: **Malicious Binaries** (abusing Windows’ default behavior of hiding known file extensions so an `invoice.pdf.exe` just looks like a PDF) and **LNK Attachments** (shortcuts that execute hidden PowerShell scripts instead of opening a file).

[Join at 30% off](https://medium.com/plans/member?source=promotion_paragraph---post_body_banner_worth_your_time_blue--dbe927df4d96------------------------------------------)

### Investigating the Phishing Attachments

**Q: Let’s play the role of the untrained user and mindlessly open the COM file. Run the `www.skype.com` file from the Phishing Case 1 folder, which flag do you get?**

> ***Answer: THM{misleading_extension}***

**Q: Continue with the second attachment from the Phishing Case 2 folder. From which URL does the malicious LNK download the next stage malware?**

> ***Answer: [http://wp16.hqywlqpa.thm:8000/cgi-bin/f](http://wp16.hqywlqpa.thm:8000/cgi-bin/f)** Methodology: To analyze an LNK (shortcut) file without accidentally infecting the machine, you have to look at its properties. I move the file t&#x6F;**&#x20;Desktop**. **Properties** menu. By navigating to the **Shortcut** tab, I could read the exact PowerShell command buried in the **Target** field. Hidden inside that command was the URL the attacker used to pull down the next stage of their malware (which, in the real world, is often something nasty like RemcosRAT).*

**Q: Finally, move on to the Phishing Case 3 folder and review its content. What is the name of the double-extension file you see there?**

> ***Answer: best-cat.jpg.exe***

---

## Task 5: Detecting Malicious Downloads in Sysmon

Finding a malicious email is only half the battle; tracking exactly what the payload did after the user clicked it is where Sysmon truly shines.

In this scenario, we investigated Phishing Case 3. The attacker used a classic technique: hiding a double-extension binary inside a ZIP archive to bypass initial email filters. To track the complete infection lifecycle, I followed a specific Sysmon Event ID chain: **File Download (11) → Extraction (11) → Execution (1) → C2 Connection (22).**

### Tracing the Infection Lifecycle

**Q: Which file did the user download via the web browser?**

> ***Answer: C:\Users\Administrator\Downloads\top-cats.zip** Methodology: I started by filtering the `Phishing-Sysmon.evtx` logs for **Event ID 11 (File Create)**. I scanned the logs looking for an `Image` path pointing to a web browser (`msedge.exe`). Sure enough, the logs showed Edge dropping a file named `top-cats.zip:Zone.Identifier` into the user's Downloads folder. (Note: The `:Zone.Identifier` is just Windows' "Mark of the Web" tagging the file as downloaded from the internet).*

**Q: In which folder did the user unarchive the suspicious file?**

> ***Answer: C:\Users\Administrator\Pictures** Methodology: Keeping the filter on **Event ID 11**, I looked at the logs that occurred immediately after the download. I watched the `TargetFilename` paths change from the main Downloads folder to a newly created subfolder as the user right-clicked and extracted the archive.*

**Q: What is the process ID of the launched phishing malware?**

> ***Answer: 5484** Methodology: To catch the exact moment of execution, I cleared my filter and switched to **Event ID 1 (Process Create)**. And use the find option that make easy to find thes search by “C:\Users\Administrator\Pictures”*

**Q: Finally, which malicious domain did the malware try to connect to?**

> ***Answer: rjj.store** Methodology: Armed with the malware’s Process ID, finding its Command and Control (C2) server was trivial. I filtered the logs for **Event ID 22 (DNS Query)** and And use the find option that make easy to find thes search by “**5484”***

---

## Task 6: Initial Access via USB (Removable Media)

You might think infected USB drives are a relic of the past, but advanced threat actors and worms like *Raspberry Robin* prove they are still incredibly effective. USB drops are dangerous because they completely bypass network firewalls and can infect a machine that isn’t even connected to the internet.

In this final scenario, we investigated a simulated attack chain where an employee plugged in a malicious USB drive. Because USB executions often rely on the user clicking a disguised file (just like phishing), the detection methodology in Sysmon is very similar.

### Tracking the USB Worm

**Q: Which USB file was launched by the user?**

> ***Answer: E:\Open Sandisk 4GB USB.exe&#x20;**&#x4D;ethodology: To find the exact file the user clicked, I opened `USB-Sysmon.evtx` and filtered for **Event ID 1 (Process Create)**. And use the find option that make easy to find thes search by “**USB”***

**Q: Which suspicious file did the malware drop to the disk?**

> ***Answer: C:\Users\Public\Documents\winupdate.exe** Methodology: Once malware executes, it usually drops a persistent payload onto the host machine. I switched my filter to **Event ID 11 (File Create)** and And use the find option that make easy to find thes search by “**USB”***

**Q: To which other USB did the malware propagate?**

> ***Answer: F:** Methodology: Worms are designed to spread. Keeping my filter on **Event ID 11**, I continued tracking the malware’s activity. Look another usb drive connected to pc.*
>
> ## Original Source and Attribution
Original Author: Lanoth_Darshana

# Original Documentation:
https://medium.com/@lanothdarshana/windows-threat-detection-1-dbe927df4d96

The original documentation belongs to its respective author. Refer to the original publication for its screenshots and walkthrough. Any reused material must comply with the author's applicable licence or permission.
# Attribution
A huge credit to Lanoth_Darshana for creating the original documentation featured in this repository!

I have completed this learning path myself and am sharing these materials here as evidence of my course completion and to track my personal learning journey.

Thanks for reading.
