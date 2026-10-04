const { spawn } = require("child_process");
const path = require("path");
const fs = require("fs");

const rootDir = path.resolve(__dirname, "..");
const backendDir = path.join(rootDir, "backend");

// Automatically locate the virtual environment python or fall back to system python
const venvWin = path.join(backendDir, "venv", "Scripts", "python.exe");
const venvUnix = path.join(backendDir, "venv", "bin", "python");

let pythonCmd = "python";
if (fs.existsSync(venvWin)) {
  pythonCmd = venvWin;
} else if (fs.existsSync(venvUnix)) {
  pythonCmd = venvUnix;
}

const args = ["-m", "uvicorn", "app.main:app", "--reload", "--port", "8000"];

console.log(`[backend] Starting FastAPI on http://localhost:8000 using: ${pythonCmd}`);

const child = spawn(pythonCmd, args, {
  cwd: backendDir,
  stdio: "inherit",
  shell: process.platform === "win32",
});

child.on("error", (err) => {
  console.error("[backend] Failed to start backend process:", err);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    console.log(`[backend] Backend process killed with signal ${signal}`);
  }
  process.exit(code || 0);
});

process.on("SIGINT", () => {
  child.kill("SIGINT");
});
process.on("SIGTERM", () => {
  child.kill("SIGTERM");
});
