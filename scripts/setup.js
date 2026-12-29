/**
 * Zero-configuration bootstrap script for AppShield AI.
 * Sets up environment files, node_modules, and python venv with a single command.
 * Usage: npm run setup
 */
const { execSync } = require("child_process");
const path = require("path");
const fs = require("fs");

const rootDir = path.resolve(__dirname, "..");
const backendDir = path.join(rootDir, "backend");
const frontendDir = path.join(rootDir, "frontend");

console.log("\n=======================================================");
echoStep("1/4: Initializing Environment Configuration Files...");
const backendEnv = path.join(backendDir, ".env");
const backendEnvExample = path.join(backendDir, ".env.example");
if (!fs.existsSync(backendEnv) && fs.existsSync(backendEnvExample)) {
  fs.copyFileSync(backendEnvExample, backendEnv);
  console.log("  [OK] Initialized backend/.env (configured for local MongoDB: mongodb://localhost:27017)");
} else {
  console.log("  [OK] backend/.env already exists.");
}

const frontendEnv = path.join(frontendDir, ".env.local");
const frontendEnvExample = path.join(frontendDir, ".env.local.example");
if (!fs.existsSync(frontendEnv) && fs.existsSync(frontendEnvExample)) {
  fs.copyFileSync(frontendEnvExample, frontendEnv);
  console.log("  [OK] Initialized frontend/.env.local");
} else {
  console.log("  [OK] frontend/.env.local already exists.");
}

echoStep("2/4: Checking Root & Frontend Dependencies...");
const rootModules = path.join(rootDir, "node_modules");
if (!fs.existsSync(rootModules)) {
  console.log("  Installing root npm tools (concurrently)...");
  execSync("npm install", { cwd: rootDir, stdio: "inherit" });
  console.log("  [OK] Root tools installed.");
} else {
  console.log("  [OK] Root tools already installed.");
}

const frontendModules = path.join(frontendDir, "node_modules");
if (!fs.existsSync(frontendModules)) {
  console.log("  Installing frontend npm packages...");
  execSync("npm install", { cwd: frontendDir, stdio: "inherit" });
  console.log("  [OK] Frontend dependencies installed.");
} else {
  console.log("  [OK] Frontend dependencies already installed.");
}

echoStep("3/4: Setting Up Backend Python Environment...");
const venvWin = path.join(backendDir, "venv", "Scripts", "python.exe");
const venvUnix = path.join(backendDir, "venv", "bin", "python");
const venvExists = fs.existsSync(venvWin) || fs.existsSync(venvUnix);

if (!venvExists) {
  let sysPython = "python";
  try {
    execSync(`${sysPython} --version`, { stdio: "ignore" });
  } catch {
    try {
      execSync("python3 --version", { stdio: "ignore" });
      sysPython = "python3";
    } catch {
      console.error("  [ERROR] Python was not found in system PATH. Please install Python 3.10+.");
      process.exit(1);
    }
  }

  console.log(`  Creating virtual environment using '${sysPython}'...`);
  execSync(`"${sysPython}" -m venv "${path.join(backendDir, "venv")}"`, { stdio: "inherit" });

  const pipCmd = process.platform === "win32"
    ? path.join(backendDir, "venv", "Scripts", "pip.exe")
    : path.join(backendDir, "venv", "bin", "pip");

  console.log("  Installing backend dependencies from requirements.txt...");
  execSync(`"${pipCmd}" install -r "${path.join(backendDir, "requirements.txt")}"`, { stdio: "inherit" });
  console.log("  [OK] Backend virtual environment and dependencies ready.");
} else {
  console.log("  [OK] Backend virtual environment already exists.");
}

echoStep("4/4: Setup Completed Successfully!");
console.log("\nYou're all set! Start the application with:");
console.log("   npm run dev\n");
console.log("Default seeded dev admin (only created in fresh local DB when configured in backend/.env):");
console.log("   Username: admin (or configured ADMIN_EMAIL / ADMIN_USERNAME)");
console.log("   Password: as configured in backend/.env (default dev: admin123)\n");
console.log("Database: Local MongoDB (mongodb://localhost:27017)");
console.log("(If local MongoDB service is not running, embedded local JSON DB is used automatically)\n");

function echoStep(msg) {
  console.log(`\n--> ${msg}`);
}
