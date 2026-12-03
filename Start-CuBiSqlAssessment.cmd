@echo off
rem CuBI SQL Server Security Assessment - cift tiklama ile baslatir ve baglanti penceresini acar.
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%~dp0Invoke-CuBiSqlAssessment.ps1" %*
echo.
pause
