# lab-04-02
What open ports did you find, and which banners were most informative?
I found only SSH and HTTP. Both banners for these services were quite informative, they were sharing the version of the service. SSH said on what type of machine it is running and HTTP did the same with a server.
SSH: SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
HTTP: Server: Apache/2.4.7 (Ubuntu)

Any false negatives or timeouts encountered? Why?
Yes, I encountered few false negatives when doing the range scane. When I put the timeout too low, under a half a second, the output was telling me all the ports are closed even if that was not true. The timeout was set too low for the script to catch anything, the services were too slow to respond in such a short time.
Also the filtered ports can timeout as well. The SYN packets sent to them will simply drop, there will be no answer. The program will wait till the set timeout is reached and then report it as a timeout.

One defensive recommendation for an admin to reduce information leakage.
Modify or even disable the banners that show too much information. This way the OS version and other detail will be hidden and not everyone with little bit knowledge of scanning and probing could access them. Also you can make the banners generic, it will make it harder to the attackers to get any information.