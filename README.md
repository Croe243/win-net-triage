A lightweight Python script for quick endpoint triage on Windows. It checks active outbound network connections, filters out local traffic and expected ports, and logs anything unusual along with the process name and executable path.

Setup and usage
* Install dependency: `pip install psutil`
* Run as Administrator: `python net_triage.py` (logs save to `C:\Logs\Triage\`)
