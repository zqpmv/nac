{{t "enroll.readme.title"}} {{.Name}}

Windows 10 1709+, Windows 11, Windows Server 2019+
{{t "enroll.windows.run"}}
  powershell -ExecutionPolicy Bypass -File .\enroll-windows.ps1 -Interface "Ethernet"

Linux, NetworkManager
{{t "enroll.linux.run"}}
  sudo sh enroll-linux.sh enp3s0

{{t "enroll.readme.after"}}
