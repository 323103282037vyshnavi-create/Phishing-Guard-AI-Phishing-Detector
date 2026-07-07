@echo off
echo ============================================================
echo   PhishGuard - Setup ^& Launch
echo ============================================================
echo.

REM Go to backend folder
cd /d "%~dp0backend"

echo [Step 1/3] Installing Python packages...
pip install flask flask-cors scikit-learn numpy pandas joblib tldextract requests
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] pip install failed.
    echo Make sure Python is installed and added to PATH.
    echo Download: https://www.python.org/downloads/
    pause
    exit /b 1
)

echo.
echo [Step 2/3] Training the ML model...
echo (This generates phishing_model.pkl - takes ~30 seconds)
echo.
python model/train_model.py
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Model training failed. Check errors above.
    pause
    exit /b 1
)

echo.
echo [Step 3/3] Starting Flask server...
echo.
echo ============================================================
echo   Backend API:  http://localhost:5000
echo   Health Check: http://localhost:5000/api/health
echo.
echo   Now open frontend\index.html in your browser!
echo   Press CTRL+C to stop the server.
echo ============================================================
echo.
python app.py
pause
