@echo off
echo ============================================================
echo   PhishGuard - Starting Server (model already trained)
echo ============================================================
echo.
cd /d "%~dp0backend"
echo Backend running at: http://localhost:5000
echo Open frontend\index.html in your browser.
echo Press CTRL+C to stop.
echo.
python app.py
pause
