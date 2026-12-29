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
          const localAddr = parts[1] || "";
          const pid = parts[parts.length - 1];
          if (
            localAddr.endsWith(`:${port}`) &&
            pid &&
            /^\d+$/.test(pid) &&
            pid !== "0" &&
            pid !== String(process.pid)
          ) {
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
  } else {
    try {
      const output = execSync(`lsof -ti tcp:${port} -sTCP:LISTEN`, { encoding: "utf8" });
      const pids = output.trim().split(/\s+/).filter((p) => /^\d+$/.test(p) && p !== String(process.pid));
      for (const pid of pids) {
        try {
          console.log(`Killing stale process (PID: ${pid}) holding port ${port}...`);
          process.kill(Number(pid), "SIGKILL");
        } catch {}
      }
    } catch {
      // Port is not currently held or lsof unavailable
    }
  }
}

console.log("[AppShield AI] Ports are clear.");
