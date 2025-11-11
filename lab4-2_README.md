# lab-04-02

What open ports did you find, and which banners were most informative?
I found only SSH and HTTP. Both banners for these services were quite informative, they were sharing the version of the service. SSH said on what type of machine it is running and HTTP did the same with a server.

Any false negatives or timeouts encountered? Why?
Yes, I encountered few false negatives when doing the range scane. When I put the timeout too low, under a half a second, the output was telling me all the ports are closed even if that was not true. The timeout was set too low for the script to catch anything, the services were too slow to respond in such a short time.

One defensive recommendation for an admin to reduce information leakage.
