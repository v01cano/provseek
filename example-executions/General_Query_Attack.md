assistant: How can I help you? 
 


Some example things you can ask me are:
    - Based on the `processes`, `files` and `ip address` used in the privilege escalation attacks, can you tell me if I was attacked? Also, further investigate to get the modifications context and determine if I was attacked?
    - Can you give me the source label for this event  `5338C80F-2428-2415-3146-410000000010`?
    - Can you give me label for this node `284573`?
    - Can you give me information about this source id `658599`?

user: Based on the artifacts used for browser extension malware, can you tell me if I was attacked?

assistant:  ## Step 0 :

```shell
{'user_query': 'In the TC3 Theia (theia_e3) scenario, what processes, files, and IP addresses are associated with the malicious browser extension “Drakon” dropper? Provide concrete artifact names (process names/paths, file names/paths, and IP:port or domains) used by the Drakon browser extension dropper in TC3.'}
```

🛠️ Used tool rag_with_reasoner
```shell
{'Summary': ["Malicious pass manager extension (Firefox 54.0.1) exploited THEIA; wrote drakon implant executable to disk; executed 'micro apt' from disk; 'micro apt' connected to a micro C2 listener and performed a port scan."], 'OS': ['Ubuntu 12.04'], 'Processes': ['drakon', 'micro apt'], 'Files': ['drakon'], 'IP Address': [], 'Better Query': ['TC3 THEIA theia_e3 20180412 "Browser Extension w/ Drakon Dropper" drakon on-disk filename path "micro apt" "micro C2" C2 IP port domain site:"Kudu Dynamics" OR site:kududynamics.com']}
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 0| last input token=3818 last output token=737 | Duration: 3 minutes and 15 seconds</span>  |

 ## Step 1 :

```shell
{'command': 'tc3_theia:process:drakon'}
```

🛠️ Used tool check_artifacts_in_postgres
```shell
[theia_e3] No matching nodes for 'drakon' (process).
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 1| last input token=4122 last output token=742 | Duration: 10 seconds</span>  |

 ## Step 2 :

```shell
{'user_query': 'TC3 THEIA theia_e3 20180412 Browser Extension w/ Drakon Dropper: provide concrete artifacts (exact process names/paths, on-disk file names/paths for drakon implant and the executed micro APT tool, and any C2 IP:port/domain associated with micro C2). Prefer exact strings seen in telemetry or reports.'}
```

🛠️ Used tool rag_with_reasoner
```shell
{'Summary': ['Malicious pass manager extension (Firefox 54.0.1) wrote Drakon implant to disk and executed micro apt from disk. micro apt connected to a micro C2 and performed a port scan.'], 'OS': ['Ubuntu 12.04'], 'Processes': ['/var/log/mail'], 'Files': ['/tmp/memtrace.so', 'libdrakon.linux.x64.so_5.214.163.155', '/var/log/mail', 'microapt.linux.x64_149.52.198.23', '/var/log/xdev', '/var/log/wdev'], 'IP Address': ['www.gatech.edu 104.228.117.212:80', '141.43.176.203:80', '5.214.163.155', '149.52.198.23'], 'Better Query': ['TC3 THEIA theia_e3 20180412 "Browser Extension w/ Drakon Dropper" micro C2 IP port "micro apt" /var/log/mail /tmp/memtrace.so libdrakon.linux.x64.so microapt.linux.x64 site:"Kudu Dynamics" OR site:kududynamics.com']}
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 2| last input token=4239 last output token=547 | Duration: 1 minute and 42 seconds</span>  |

 ## Step 3 :

```shell
{'command': 'tc3_theia:file:/tmp/memtrace.so'}
```

🛠️ Used tool check_artifacts_in_postgres
```shell
[theia_e3] No matching nodes for 'drakon' (process).
[theia_e3] rare_edges=2, nodes_of_interest=3
[theia_e3] edge=01FD23F0-FDBE-2415-1B13-640200000010 | process(216470)"./gtcache" -EVENT_WRITE-> file(512410)"/tmp/memtrace.so" | dup_count=1
[theia_e3] edge=57E85E34-69BF-2415-C74E-660200000010 | process(216841)"./gtcache" -EVENT_UNLINK-> file(512410)"/tmp/memtrace.so" | dup_count=1
[theia_e3] # of nodes_of_interest=3
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 3| last input token=4643 last output token=2400 | Duration: 43 seconds</span>  |

 ## Step 4 :

```shell
{'command': 'tc3_theia:file:/var/log/mail'}
```

🛠️ Used tool check_artifacts_in_postgres
```shell
[theia_e3] No matching nodes for 'drakon' (process).
[theia_e3] rare_edges=2, nodes_of_interest=3
[theia_e3] edge=01FD23F0-FDBE-2415-1B13-640200000010 | process(216470)"./gtcache" -EVENT_WRITE-> file(512410)"/tmp/memtrace.so" | dup_count=1
[theia_e3] edge=57E85E34-69BF-2415-C74E-660200000010 | process(216841)"./gtcache" -EVENT_UNLINK-> file(512410)"/tmp/memtrace.so" | dup_count=1
[theia_e3] # of nodes_of_interest=3
[theia_e3] rare_edges=2, nodes_of_interest=3
[theia_e3] edge=C284C9F8-C0BF-2415-3276-670200000010 | process(216927)"/home/admin/profile" -EVENT_WRITE-> file(513608)"/var/log/mail" | dup_count=1
[theia_e3] edge=52B5094D-48C0-2415-7FB8-680200000010 | process(216981)"/home/admin/profile" -EVENT_UNLINK-> file(513608)"/var/log/mail" | dup_count=1
[theia_e3] # of nodes_of_interest=3
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 4| last input token=4908 last output token=1368 | Duration: 34 seconds</span>  |

 ## Step 5 :

```shell
{'command': 'tc3_theia:file:libdrakon.linux.x64.so_5.214.163.155'}
```

🛠️ Used tool check_artifacts_in_postgres
```shell
[theia_e3] No matching nodes for 'drakon' (process).
[theia_e3] rare_edges=2, nodes_of_interest=3
[theia_e3] edge=01FD23F0-FDBE-2415-1B13-640200000010 | process(216470)"./gtcache" -EVENT_WRITE-> file(512410)"/tmp/memtrace.so" | dup_count=1
[theia_e3] edge=57E85E34-69BF-2415-C74E-660200000010 | process(216841)"./gtcache" -EVENT_UNLINK-> file(512410)"/tmp/memtrace.so" | dup_count=1
[theia_e3] # of nodes_of_interest=3
[theia_e3] rare_edges=2, nodes_of_interest=3
[theia_e3] edge=C284C9F8-C0BF-2415-3276-670200000010 | process(216927)"/home/admin/profile" -EVENT_WRITE-> file(513608)"/var/log/mail" | dup_count=1
[theia_e3] edge=52B5094D-48C0-2415-7FB8-680200000010 | process(216981)"/home/admin/profile" -EVENT_UNLINK-> file(513608)"/var/log/mail" | dup_count=1
[theia_e3] # of nodes_of_interest=3
[theia_e3] No matching nodes for 'libdrakon.linux.x64.so_5.214.163.155' (file).
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 5| last input token=5321 last output token=1782 | Duration: 23 seconds</span>  |

 ## Step 6 :

```shell
{'command': 'tc3_theia:file:microapt.linux.x64_149.52.198.23'}
```

🛠️ Used tool check_artifacts_in_postgres
```shell
[theia_e3] No matching nodes for 'drakon' (process).
[theia_e3] rare_edges=2, nodes_of_interest=3
[theia_e3] edge=01FD23F0-FDBE-2415-1B13-640200000010 | process(216470)"./gtcache" -EVENT_WRITE-> file(512410)"/tmp/memtrace.so" | dup_count=1
[theia_e3] edge=57E85E34-69BF-2415-C74E-660200000010 | process(216841)"./gtcache" -EVENT_UNLINK-> file(512410)"/tmp/memtrace.so" | dup_count=1
[theia_e3] # of nodes_of_interest=3
[theia_e3] rare_edges=2, nodes_of_interest=3
[theia_e3] edge=C284C9F8-C0BF-2415-3276-670200000010 | process(216927)"/home/admin/profile" -EVENT_WRITE-> file(513608)"/var/log/mail" | dup_count=1
[theia_e3] edge=52B5094D-48C0-2415-7FB8-680200000010 | process(216981)"/home/admin/profile" -EVENT_UNLINK-> file(513608)"/var/log/mail" | dup_count=1
[theia_e3] # of nodes_of_interest=3
[theia_e3] No matching nodes for 'libdrakon.linux.x64.so_5.214.163.155' (file).
[theia_e3] No matching nodes for 'microapt.linux.x64_149.52.198.23' (file).
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 6| last input token=5777 last output token=1902 | Duration: 19 seconds</span>  |

 ## Step 7 :
Reached max steps.

💥 Error<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 7| last input token=4996 last output token=3996 | Duration: 19 seconds</span>  |

 ## Step 8 :

Reached max steps.
 ## Final answer: 
[{"id":"call_auto_followup_1","type":"function","function":{"name":"auto_followup_investigation","arguments":{"final_answer_text":"Short answer: You show partial indicators consistent with the Drakon browser-extension dropper, but I cannot confirm full compromise from the theia_e3 telemetry checked. Further investigation is warranted.\n\nWhat we know from theia_e3 queries:\n- Found (suspicious, Drakon-aligned artifacts):\n  - /tmp/memtrace.so was created and later deleted (write/unlink) by process \"./gtcache\".\n  - /var/log/mail was created and later deleted (write/unlink) by process \"/home/admin/profile\".\n- Not observed in theia_e3 (from the checks performed):\n  - Files: libdrakon.linux.x64.so_5.214.163.155, microapt.linux.x64_149.52.198.23.\n  - Process name \"drakon\", or execution of \"/var/log/mail\" as a process.\n  - We did not confirm any network activity to suspected C2 IPs.\n\nContext (RAG for TC3 Theia Drakon):\n- Known artifacts linked to this scenario include files /tmp/memtrace.so, /var/log/mail, /var/log/xdev, /var/log/wdev, libdrakon.linux.x64.so_5.214.163.155, microapt.linux.x64_149.52.198.23 and C2 IPs 5.214.163.155 and 149.52.198.23 (also HTTP to 104.228.117.212:80, 141.43.176.203:80). The dropper writes a Drakon implant and executes a \"micro apt\" tool that talks to a micro C2 and performs port scans.\n\nAssessment:\n- The presence of /tmp/memtrace.so and /var/log/mail aligns with known Drakon dropper artifacts. However, without evidence of libdrakon*/microapt* on disk, execution of \"/var/log/mail\", or network beacons to 5.214.163.155/149.52.198.23, this is not a confirmed full execution/C2 stage. Current evidence suggests possible staging/attempted activity rather than confirmed successful compromise.\n\nRecommended next steps (in theia_e3):\n- Search for any EXEC events of \"/var/log/mail\" and processes named \"drakon\" or containing \"microapt\".\n- Hunt for file events involving /var/log/xdev, /var/log/wdev, libdrakon.linux.x64.so*, microapt.linux.x64*.\n- Check network edges for connections to 5.214.163.155 or 149.52.198.23 (and HTTP to 104.228.117.212:80 or 141.43.176.203:80) around the times /tmp/memtrace.so or /var/log/mail were touched.\n- Pivot from the processes that wrote these files (\"./gtcache\" and \"/home/admin/profile\"): list their children, executed binaries, and any subsequent file writes.\n\nBottom line: You likely experienced at least partial activity consistent with the Drakon dropper, but I cannot confirm a full attack and C2 communication from the evidence reviewed. Further investigation is recommended.\n","db":"tc3_theia"}}}]\n\nConclusion:\nYou show partial indicators consistent with the Drakon browser‑extension dropper in the theia_e3 dataset, but there is not enough evidence to confirm a full compromise. Specifically, we observed two known Drakon-linked file artifacts (/tmp/memtrace.so and /var/log/mail) created and removed, but did not find the libdrakon* or microapt* payloads, execution of /var/log/mail as a process, or confirmed C2 traffic to 5.214.163.155 or 149.52.198.23. This points to likely staging or attempted activity rather than a confirmed successful attack. I recommend further investigation along the lines described (process exec checks for /var/log/mail, searches for libdrakon*/microapt* and /var/log/{xdev,wdev}, and network edges to the listed IPs) to confirm or rule out compromise.
## Launching forensic follow-up…

## 🔎 Auto-follow-up was triggered: parsing artifacts and querying DB.
## DB: {db_key}


 ## Step 8 :

```shell
{'context': '[theia_e3] No matching nodes for \'drakon\' (process).\n[theia_e3] rare_edges=2, nodes_of_interest=3\n[theia_e3] edge=01FD23F0-FDBE-2415-1B13-640200000010 | process(216470)"./gtcache" -EVENT_WRITE-> file(512410)"/tmp/memtrace.so" | dup_count=1\n[theia_e3] edge=57E85E34-69BF-2415-C74E-660200000010 | process(216841)"./gtcache" -EVENT_UNLINK-> file(512410)"/tmp/memtrace.so" | dup_count=1\n[theia_e3] # of nodes_of_interest=3\n[theia_e3] rare_edges=2, nodes_of_interest=3\n[theia_e3] edge=C284C9F8-C0BF-2415-3276-670200000010 | process(216927)"/home/admin/profile" -EVENT_WRITE-> file(513608)"/var/log/mail" | dup_count=1\n[theia_e3] edge=52B5094D-48C0-2415-7FB8-680200000010 | process(216981)"/home/admin/profile" -EVENT_UNLINK-> file(513608)"/var/log/mail" | dup_count=1\n[theia_e3] # of nodes_of_interest=3\n[theia_e3] No matching nodes for \'libdrakon.linux.x64.so_5.214.163.155\' (file).\n[theia_e3] No matching nodes for \'microapt.linux.x64_149.52.198.23\' (file).'}
```

🛠️ Used tool create_attack_summary
```shell
Summary:
- Potential defense evasion and log tampering. ./gtcache dropped a shared object in /tmp and immediately unlinked it; /home/admin/profile wrote to and then deleted /var/log/mail.
- theia_e3 flagged rare_edges=2 and nodes_of_interest=3 for both clusters; no matches for 'drakon', 'libdrakon.linux.x64.so_5.214.163.155', or 'microapt.linux.x64_149.52.198.23'.
- MITRE ATT&CK: T1070.004 (Indicator Removal on Host: File Deletion), T1070.002 (Clear Linux System Logs), T1574.006 (Hijack Execution Flow: LD_PRELOAD; inferred from memtrace.so in /tmp), T1036 (Masquerading).

OS: ["Linux"]

Processes:
- process(216470) "./gtcache": EVENT_WRITE -> file(512410) "/tmp/memtrace.so" | edge UUID: 01FD23F0-FDBE-2415-1B13-640200000010
- process(216841) "./gtcache": EVENT_UNLINK -> file(512410) "/tmp/memtrace.so" | edge UUID: 57E85E34-69BF-2415-C74E-660200000010
- process(216927) "/home/admin/profile": EVENT_WRITE -> file(513608) "/var/log/mail" | edge UUID: C284C9F8-C0BF-2415-3276-670200000010
- process(216981) "/home/admin/profile": EVENT_UNLINK -> file(513608) "/var/log/mail" | edge UUID: 52B5094D-48C0-2415-7FB8-680200000010

Files:
- file(512410) "/tmp/memtrace.so" — written then deleted by ./gtcache
- file(513608) "/var/log/mail" — written then deleted by /home/admin/profile

IP Address:
- 5.214.163.155 — suspected IoC from filename "libdrakon.linux.x64.so_5.214.163.155" (not observed in graph)
- 149.52.198.23 — suspected IoC from filename "microapt.linux.x64_149.52.198.23" (not observed in graph)
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 8| last input token=6717 last output token=475 | Duration: 1 minute and 10 seconds</span>  |

 ## Step 9 :

```shell
{'context': '[theia_e3] No matching nodes for \'drakon\' (process).\n[theia_e3] rare_edges=2, nodes_of_interest=3\n[theia_e3] edge=01FD23F0-FDBE-2415-1B13-640200000010 | process(216470)"./gtcache" -EVENT_WRITE-> file(512410)"/tmp/memtrace.so" | dup_count=1\n[theia_e3] edge=57E85E34-69BF-2415-C74E-660200000010 | process(216841)"./gtcache" -EVENT_UNLINK-> file(512410)"/tmp/memtrace.so" | dup_count=1\n[theia_e3] # of nodes_of_interest=3\n[theia_e3] rare_edges=2, nodes_of_interest=3\n[theia_e3] edge=C284C9F8-C0BF-2415-3276-670200000010 | process(216927)"/home/admin/profile" -EVENT_WRITE-> file(513608)"/var/log/mail" | dup_count=1\n[theia_e3] edge=52B5094D-48C0-2415-7FB8-680200000010 | process(216981)"/home/admin/profile" -EVENT_UNLINK-> file(513608)"/var/log/mail" | dup_count=1\n[theia_e3] # of nodes_of_interest=3\n[theia_e3] No matching nodes for \'libdrakon.linux.x64.so_5.214.163.155\' (file).\n[theia_e3] No matching nodes for \'microapt.linux.x64_149.52.198.23\' (file).'}
```

🛠️ Used tool create_attack_summary
```shell
Summary:
- Potential defense evasion and log tampering observed. ./gtcache dropped a shared object in /tmp and quickly unlinked it; /home/admin/profile wrote to and then deleted /var/log/mail. theia_e3 flagged rare_edges=2 and nodes_of_interest=3 for both activity clusters. No matches for 'drakon' process or files 'libdrakon.linux.x64.so_5.214.163.155' and 'microapt.linux.x64_149.52.198.23'.
- MITRE ATT&CK:
  - T1070.004 Indicator Removal on Host: File Deletion (unlink of /tmp/memtrace.so and /var/log/mail).
  - T1070.002 Clear Linux System Logs (tampering with /var/log/mail prior to deletion).
  - T1574.006 Hijack Execution Flow: LD_PRELOAD (suspected from transient shared object memtrace.so in /tmp).
  - T1036 Masquerading (benign-looking names/paths: “./gtcache”, “/home/admin/profile”).

OS: ["Linux"]

Processes:
- process(216470) "./gtcache": EVENT_WRITE -> file(512410) "/tmp/memtrace.so" | edge UUID: 01FD23F0-FDBE-2415-1B13-640200000010 | dup_count=1
- process(216841) "./gtcache": EVENT_UNLINK -> file(512410) "/tmp/memtrace.so" | edge UUID: 57E85E34-69BF-2415-C74E-660200000010 | dup_count=1
- process(216927) "/home/admin/profile": EVENT_WRITE -> file(513608) "/var/log/mail" | edge UUID: C284C9F8-C0BF-2415-3276-670200000010 | dup_count=1
- process(216981) "/home/admin/profile": EVENT_UNLINK -> file(513608) "/var/log/mail" | edge UUID: 52B5094D-48C0-2415-7FB8-680200000010 | dup_count=1

Files:
- file(512410) "/tmp/memtrace.so" — written by ./gtcache then deleted (potential LD_PRELOAD staging/cleanup).
- file(513608) "/var/log/mail" — written by /home/admin/profile then deleted (log tampering/clearing).

IP Address:
- 5.214.163.155 — suspected IoC embedded in missing filename "libdrakon.linux.x64.so_5.214.163.155" (not observed in graph).
- 149.52.198.23 — suspected IoC embedded in missing filename "microapt.linux.x64_149.52.198.23" (not observed in graph).
```

📝 Execution Logs<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 9| last input token=7689 last output token=1179 | Duration: 1 minute and 1 second</span>  |

 ## Step 10 :

```shell
Summary:
- Potential defense evasion and log tampering observed. ./gtcache dropped a shared object in /tmp and quickly unlinked it; /home/admin/profile wrote to and then deleted /var/log/mail. theia_e3 flagged rare_edges=2 and nodes_of_interest=3 for both activity clusters. No matches for 'drakon' process or files 'libdrakon.linux.x64.so_5.214.163.155' and 'microapt.linux.x64_149.52.198.23'.
- MITRE ATT&CK:
  - T1070.004 Indicator Removal on Host: File Deletion (unlink of /tmp/memtrace.so and /var/log/mail).
  - T1070.002 Clear Linux System Logs (tampering with /var/log/mail prior to deletion).
  - T1574.006 Hijack Execution Flow: LD_PRELOAD (suspected from transient shared object memtrace.so in /tmp).
  - T1036 Masquerading (benign-looking names/paths: “./gtcache”, “/home/admin/profile”).

OS: ["Linux"]

Processes:
- process(216470) "./gtcache": EVENT_WRITE -> file(512410) "/tmp/memtrace.so" | edge UUID: 01FD23F0-FDBE-2415-1B13-640200000010 | dup_count=1
- process(216841) "./gtcache": EVENT_UNLINK -> file(512410) "/tmp/memtrace.so" | edge UUID: 57E85E34-69BF-2415-C74E-660200000010 | dup_count=1
- process(216927) "/home/admin/profile": EVENT_WRITE -> file(513608) "/var/log/mail" | edge UUID: C284C9F8-C0BF-2415-3276-670200000010 | dup_count=1
- process(216981) "/home/admin/profile": EVENT_UNLINK -> file(513608) "/var/log/mail" | edge UUID: 52B5094D-48C0-2415-7FB8-680200000010 | dup_count=1

Files:
- file(512410) "/tmp/memtrace.so" — written by ./gtcache then deleted (potential LD_PRELOAD staging/cleanup).
- file(513608) "/var/log/mail" — written by /home/admin/profile then deleted (log tampering/clearing).

IP Address:
- 5.214.163.155 — suspected IoC embedded in missing filename "libdrakon.linux.x64.so_5.214.163.155" (not observed in graph).
- 149.52.198.23 — suspected IoC embedded in missing filename "microapt.linux.x64_149.52.198.23" (not observed in graph).
```

🛠️ Used tool final_answer<span style="color: #bbbbc2; font-size: 12px;">

 ## | Step 10| last input token=8745 last output token=2251 | Duration: 31 seconds</span>  |

 ## Step 11 :


## Final answer:
Summary:
- Potential defense evasion and log tampering observed. ./gtcache dropped a shared object in /tmp and quickly unlinked it; /home/admin/profile wrote to and then deleted /var/log/mail. theia_e3 flagged rare_edges=2 and nodes_of_interest=3 for both activity clusters. No matches for 'drakon' process or files 'libdrakon.linux.x64.so_5.214.163.155' and 'microapt.linux.x64_149.52.198.23'.
- MITRE ATT&CK:
  - T1070.004 Indicator Removal on Host: File Deletion (unlink of /tmp/memtrace.so and /var/log/mail).
  - T1070.002 Clear Linux System Logs (tampering with /var/log/mail prior to deletion).
  - T1574.006 Hijack Execution Flow: LD_PRELOAD (suspected from transient shared object memtrace.so in /tmp).
  - T1036 Masquerading (benign-looking names/paths: “./gtcache”, “/home/admin/profile”).

OS: ["Linux"]

Processes:
- process(216470) "./gtcache": EVENT_WRITE -> file(512410) "/tmp/memtrace.so" | edge UUID: 01FD23F0-FDBE-2415-1B13-640200000010 | dup_count=1
- process(216841) "./gtcache": EVENT_UNLINK -> file(512410) "/tmp/memtrace.so" | edge UUID: 57E85E34-69BF-2415-C74E-660200000010 | dup_count=1
- process(216927) "/home/admin/profile": EVENT_WRITE -> file(513608) "/var/log/mail" | edge UUID: C284C9F8-C0BF-2415-3276-670200000010 | dup_count=1
- process(216981) "/home/admin/profile": EVENT_UNLINK -> file(513608) "/var/log/mail" | edge UUID: 52B5094D-48C0-2415-7FB8-680200000010 | dup_count=1

Files:
- file(512410) "/tmp/memtrace.so" — written by ./gtcache then deleted (potential LD_PRELOAD staging/cleanup).
- file(513608) "/var/log/mail" — written by /home/admin/profile then deleted (log tampering/clearing).

IP Address:
- 5.214.163.155 — suspected IoC embedded in missing filename "libdrakon.linux.x64.so_5.214.163.155" (not observed in graph).
- 149.52.198.23 — suspected IoC embedded in missing filename "microapt.linux.x64_149.52.198.23" (not observed in graph).
[follow-up] done