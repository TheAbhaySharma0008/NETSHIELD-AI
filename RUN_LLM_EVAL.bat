@echo off
cd /d "%~dp0"
echo Installing the Anthropic package (one time)...
venv\Scripts\python.exe -m pip install --quiet "anthropic>=0.40.0"
echo Running the Claude agent evaluation (about 5-10 minutes)...
venv\Scripts\python.exe experiments\run_llm_agent_eval.py
if errorlevel 1 (echo. & echo The evaluation stopped. If it says ANTHROPIC_API_KEY is not set, put your key after ANTHROPIC_API_KEY= in .env and run this again. & pause & exit /b 1)
echo.
echo Done. Results: experiments\results\llm_agent_evaluation.json
pause
