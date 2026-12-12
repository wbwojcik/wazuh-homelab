# 16 - Weekly summary email

The alert emails only cover the urgent stuff. Once a week I also want the bigger picture for each laptop:
what happened, every USB device that was plugged in (not only new ones), and which new programs,
documents and archives showed up. So every Sunday evening the server sends one email per laptop.

<img src="img/email-weekly-summary.png" alt="Example weekly summary email (sample data)" width="700">

Each email starts with a one-line verdict in colour: red if there were urgent alerts, orange if a USB
device was plugged in for the very first time, green for a quiet week. Then:

- **Things to look at**: every urgent alert, grouped, with what exactly it was about (the file and the
  program that made it, the device, the account) and a short "what to do" note.
- **USB devices connected**: time, device name and kind, and whether Windows had seen it before.
  One device often shows up as several parts (a security key is a USB device, a keyboard and a smart
  card reader at once), so the script merges events that come within 90 seconds. When the laptop starts
  or wakes up, Windows re-detects the camera, Bluetooth and anything left plugged in; those bursts are
  counted separately and not listed.
- **New files in your folders**: programs, scripts, documents, archives and disk images in your user
  folder (not AppData) and on other drives.
- **Background**: files installed by Windows Update and app updaters, one line per app, so anything
  unfamiliar stands out.

The subject is `Wazuh Alert - LAPTOP-1 - weekly summary <dates>: N urgent, N USB, N new files`, so the
same mail-app rule that sorts alert emails per laptop sorts these too. A laptop that wasn't connected
to Wazuh at all that week gets no email. New laptops are picked up automatically.

## What it needs

| What | Where |
|---|---|
| Script | [server/wazuh-weekly-summary.py](../server/wazuh-weekly-summary.py), installed to `/usr/local/bin/` |
| Every USB connection | Windows Security event 6416, Wazuh's own rule 60227. Off by default: turn on the **Plug and Play Events** audit setting (it's in [windows/audit-settings.ps1](../windows/audit-settings.ps1)) |
| Never-seen USB device | rule 100221 from [docs/04](04-windows-logging.md) |
| New files in user folders | Wazuh file watch on Downloads, Desktop and Documents, only the file types that matter: [server/agent.conf.d/user-files-watch.xml](../server/agent.conf.d/user-files-watch.xml) (rule 554) |
| New programs anywhere | Sysmon file-create, rule 100140 from [docs/05](05-noise-tuning.md) (laptops with Sysmon) |
| USB device names | `usb.ids` from the `usbutils` package, for devices Windows only calls "USB Composite Device" |

Before the audit setting, Windows only logged a device the first time it was ever plugged in, so repeat
connections were invisible.

## 1. Laptop (PowerShell as Administrator, once per laptop)

```powershell
auditpol /set /subcategory:"{0CCE9248-69AE-11D9-BED3-505054503030}" /success:enable
auditpol /get /subcategory:"{0CCE9248-69AE-11D9-BED3-505054503030}"
```

The second line should show `Success`. Unplug and plug in any USB device and you should see rule 60227
on the dashboard. Changing the audit policy also fires the "audit policy changed" email (100231); that
one was you.

## 2. File watch (server)

```powershell
scp -i $HOME\.ssh\wazuh server\agent.conf.d\user-files-watch.xml admin@10.10.0.1:/tmp/
```

```bash
sudo -i
sed -i 's/\r$//' /tmp/user-files-watch.xml
cp /var/ossec/etc/shared/default/agent.conf /var/ossec/etc/shared/default/agent.conf.bak-$(date +%F)
cat /tmp/user-files-watch.xml >> /var/ossec/etc/shared/default/agent.conf
/var/ossec/bin/verify-agent-conf
```

The first scan of Downloads and Documents took about 15 minutes on my laptop. A file only counts as new
after that scan ends (`File integrity monitoring scan ended` in the agent's `ossec.log`). Warnings like
`Cannot open 'c:\users\...\documents\my music': Access is denied` are harmless: those are old Windows
folder links.

## 3. Script and schedule (server)

```powershell
scp -i $HOME\.ssh\wazuh server\wazuh-weekly-summary.py admin@10.10.0.1:/tmp/
```

```bash
sudo -i
sed -i 's/\r$//' /tmp/wazuh-weekly-summary.py
apt install -y usbutils
install -m 755 /tmp/wazuh-weekly-summary.py /usr/local/bin/
DIGEST_TZ=UTC /usr/local/bin/wazuh-weekly-summary.py --dry-run | less
```

I want it on Sunday at 20:00 local time. Cron on the VM runs in UTC, so the cron line runs at two UTC
hours and the script only sends on the run that is 20:00 in `DIGEST_TZ`. That way it stays 20:00 in
summer and winter time. Set `DIGEST_TZ` to your own zone, e.g. `Europe/Berlin`, and pick the two UTC
hours around 20:00 there:

```bash
echo '0 18,19 * * 0 root SUMMARY_AT_HOUR=20 DIGEST_TZ=Europe/Berlin DIGEST_FROM=you@gmail.com DIGEST_TO=you@example.com /usr/local/bin/wazuh-weekly-summary.py >> /var/log/wazuh-weekly-summary.log 2>&1' > /etc/cron.d/wazuh-weekly-summary
```

Send one now to see it:

```bash
SUMMARY_AGENT=LAPTOP-1 DIGEST_TZ=Europe/Berlin DIGEST_FROM=you@gmail.com DIGEST_TO=you@example.com /usr/local/bin/wazuh-weekly-summary.py
```

## Changing it

| Want | Do |
|---|---|
| Look at the HTML without sending | `--html` writes `/tmp/weekly-<laptop>.html` |
| Only one laptop | `SUMMARY_AGENT=LAPTOP-1` |
| Also an email for the Wazuh server itself | `SUMMARY_SERVER=1` |
| Also a short email for laptops that were off all week | `SUMMARY_OFFLINE=1` |
| More days | `SUMMARY_DAYS=14` |
| More file types or folders | edit `restrict=` and the folder list in `user-files-watch.xml` on the server, then `verify-agent-conf` |
| Other "what to do" texts | the `HOWTO_CHECK` list in the email part of the script |
