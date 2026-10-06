const { spawn, execSync } = require("child_process");
const path = require("path");
const fs = require("fs");
const net = require("net");

const rootDir = path.resolve(__dirname, "..");
const backendDir = path.join(rootDir, "backend");
const frontendDir = path.join(rootDir, "frontend");

// 1. Auto-initialize environment files if missing (Zero-configuration clone support)
const backendEnv = path.join(backendDir, ".env");
const backendEnvExample = path.join(backendDir, ".env.example");
if (!fs.existsSync(backendEnv) && fs.existsSync(backendEnvExample)) {
  try {
    fs.copyFileSync(backendEnvExample, backendEnv);
    console.log("[setup] [OK] Auto-initialized backend/.env from .env.example (configured for local MongoDB: mongodb://localhost:27017)");
  } catch (err) {
    console.warn("[setup] Could not copy backend/.env.example:", err.message);
  }
}

const frontendEnv = path.join(frontendDir, ".env.local");
const frontendEnvExample = path.join(frontendDir, ".env.local.example");
if (!fs.existsSync(frontendEnv) && fs.existsSync(frontendEnvExample)) {
  try {
    fs.copyFileSync(frontendEnvExample, frontendEnv);
    console.log("[setup] [OK] Auto-initialized frontend/.env.local from .env.local.example");
  } catch (err) {
    console.warn("[setup] Could not copy frontend/.env.local.example:", err.message);
  }
}

// 2. Check local MongoDB status for immediate user feedback
function checkMongoLocal() {
  const socket = new net.Socket();
  socket.setTimeout(800);
  socket.on("connect", () => {
    console.log("[database] [OK] Local MongoDB detected on localhost:27017.");
    socket.destroy();
  });
  socket.on("timeout", () => {
    console.log("[database] [Notice] Local MongoDB service is not detected on localhost:27017. AppShield AI will automatically use the built-in embedded local file database fallback (zero setup required).");
    socket.destroy();
  });
  socket.on("error", () => {
    console.log("[database] [Notice] Local MongoDB service is not running on localhost:27017. AppShield AI will automatically use the built-in embedded local file database fallback (zero setup required).");
  });
  socket.connect(27017, "127.0.0.1");
}
checkMongoLocal();

// 3. Automatically locate the virtual environment python or auto-bootstrap if missing
const venvWin = path.join(backendDir, "venv", "Scripts", "python.exe");
const venvUnix = path.join(backendDir, "venv", "bin", "python");

let pythonCmd = "python";
if (fs.existsSync(venvWin)) {
  pythonCmd = venvWin;
} else if (fs.existsSync(venvUnix)) {
  pythonCmd = venvUnix;
} else {
  let sysPython = "python";
  try {
    execSync(`${sysPython} --version`, { stdio: "ignore" });
  } catch {
    try {
      execSync("python3 --version", { stdio: "ignore" });
      sysPython = "python3";
    } catch {
      console.error("[backend] [Error] Python was not found in system PATH. Please ensure Python 3.10+ is installed.");
    }
  }

  const targetVenv = path.join(backendDir, "venv");
  console.log(`[setup] Backend virtual environment not found in ${targetVenv}.`);
  console.log(`[setup] Attempting to auto-create virtual environment with ${sysPython}...`);
  try {
    execSync(`"${sysPython}" -m venv "${targetVenv}"`, { stdio: "inherit" });
    const newlyCreated = process.platform === "win32" ? venvWin : venvUnix;
    if (fs.existsSync(newlyCreated)) {
      pythonCmd = newlyCreated;
      console.log(`[setup] Installing backend dependencies from requirements.txt...`);
      const pipCmd = process.platform === "win32"
        ? path.join(backendDir, "venv", "Scripts", "pip.exe")
        : path.join(backendDir, "venv", "bin", "pip");
      execSync(`"${pipCmd}" install -r "${path.join(backendDir, "requirements.txt")}"`, { stdio: "inherit" });
      console.log(`[setup] [OK] Backend virtual environment created and dependencies installed.`);
    }
  } catch (bootstrapErr) {
    console.warn(`[setup] Auto-bootstrap venv skipped (${bootstrapErr.message}). Using system Python: ${sysPython}`);
    pythonCmd = sysPython;
  }
}

const args = ["-m", "uvicorn", "app.main:app", "--reload", "--port", "8000"];

console.log(`[backend] Starting FastAPI on http://localhost:8000 using: ${pythonCmd}`);

const child = spawn(pythonCmd, args, {
  cwd: backendDir,
  stdio: "inherit",
  shell: process.platform === "win32",
});

function killProcessTree(pid) {
  if (!pid) return;
  if (process.platform === "win32") {
    try {
      require("child_process").execSync(`taskkill /pid ${pid} /T /F`, { stdio: "ignore" });
    } catch {}
  } else {
    try {
      process.kill(-pid, "SIGTERM");
    } catch {
      try {
        process.kill(pid, "SIGTERM");
      } catch {}
    }
  }
}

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
  killProcessTree(child.pid);
  process.exit(0);
});
process.on("SIGTERM", () => {
  killProcessTree(child.pid);
  process.exit(0);
});
process.on("exit", () => {
  killProcessTree(child.pid);
});
