# wazuh-logtest samples

Paste these raw logs into `sudo /var/ossec/bin/wazuh-logtest` on the manager to confirm a rule matches **without** running the attack. Each file notes the rule it should trigger. This is the fast tuning loop referenced in `docs/02` and `docs/04`.

For Windows eventchannel events, `wazuh-logtest` expects the full JSON that the agent forwards. The `.txt` files here are trimmed examples - the field names (`win.system.eventID`, `win.eventdata.*`) are what matters and match the decoders. If a paste doesn't decode cleanly, capture a real event from your own box: in *Discover*, open a matching event, copy its `full_log`/`previous_output`, and replay that.

| File | Should match | Rule |
|------|--------------|------|
| ssh-failed.txt | sshd failed password (feed 6+ to trigger the correlation) | 5760 -> 100100 |
| win-4625.txt | Windows logon failure | -> 100110 (after 8) |
| win-4720.txt | New local user | 100150 |
| win-4732-admins.txt | Added to Administrators | 100151 |
| win-1102.txt | Security log cleared | 100170 |

> Threshold/correlation rules (100100, 100110) only fire after the configured count within the timeframe, so a single paste shows the base event decoding but not the final alert. Use these to confirm decoding and field extraction; use the live simulation to confirm the correlation fires.
