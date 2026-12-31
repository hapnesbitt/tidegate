# Give each message long enough for the virus scan and DNS checks. The scan is tried twice (timeout 15 s, retransmits 1 in
# antivirus.conf): if Rspamd stops before the second try ends, its answer doesn't say that the virus scan failed, and
# Tidegate takes the message for scanned. Keep this above 30 s, and below rspamd.timeout in tidegate.toml (60 s).
task_timeout = 45s;
