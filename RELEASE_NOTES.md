The first release. The archives contain the `ffig` command and the `ffigui` desktop app, built and tested on the distribution in their name:

```
tar -xzf ffig-kali-x86_64.tar.gz
./ffig/install.sh
```

What it does:

- Fuzzes paths, parameters, headers, bodies and virtual hosts over HTTP/1.1, pipelined HTTP/1.1 and HTTP/2, with 20 MB of memory for a million words.
- Logs in through a form or a list of steps, and again when the session ends.
- Notices when the target goes down, restarts it with your command, and writes the shortest request that caused it as a Python script.
- Divides a scan between copies of the target.
- Writes an HTML report of what was tested and found.
- `ffig --update` and `ffig --uninstall`; the app updates itself when it starts, which can be turned off in its Help menu.

ffig is now under the GNU AGPL, version 3 or later. Only scan what you have permission to test.
