# Example only. Run from an elevated prompt after copying das-hound.exe.
# Replace the path with the installed binary location.

$binary = "C:\Program Files\das-hound\das-hound.exe"
sc.exe create DasHound binPath= "`"$binary`" run --windows-service" start= auto
sc.exe description DasHound "D.A.S.Hound AusCert collector"
sc.exe start DasHound
