const { execSync } = require("child_process");

const ports = [3000, 3001, 8000];

console.log("[AppShield AI] Checking and releasing ports:", ports.join(", "));

for (const port of ports) {
  if (process.platform === "win32") {
    try {
      const output = execSync(`netstat -ano | findstr :${port}`, { encoding: "utf8" });
      const lines = output.trim().split("\n");
      const pids = new Set();
      for (const line of lines) {
        if (line.includes("LISTENING")) {
          const parts = line.trim().split(/\s+/);
          const pid = parts[parts.length - 1];
          if (pid && pid !== "0" && pid !== String(process.pid)) {
            pids.add(pid);
          }
        }
      }
      for (const pid of pids) {
        try {
          console.log(`Killing stale process (PID: ${pid}) holding port ${port}...`);
          execSync(`taskkill /F /PID ${pid} /T`, { stdio: "ignore" });
        } catch {}
      }
    } catch {
      // Port is not currently held
    }
  }
}

console.log("[AppShield AI] Ports are clear.");
