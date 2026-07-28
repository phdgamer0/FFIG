const fs = require('fs');
let code = fs.readFileSync('App.tsx', 'utf-8');

// The stats are already partially wired:
// const [stats, setStats] = useState({ jobs: 0, totalJobs: 0, rps: 0, execTime: '00:00:00.000' });

// In run_fuzzer, after unlistenLog, we need to parse execution time and RPS if it's there.
// If the core doesn't print it, let's just make the frontend measure it itself to be 100% accurate!

code = code.replace(
  `      const response: string = await invoke('run_fuzzer', { args });`,
  `      const startTimeStr = Date.now();
      const timerInterval = setInterval(() => {
        const diff = Date.now() - startTimeStr;
        const d = new Date(diff);
        const execStr = d.toISOString().slice(11, 23); // HH:mm:ss.SSS
        setStats(prev => {
          // Calculate RPS: hits/jobs per second. Let's use jobs.
          const rps = diff > 0 ? Math.floor((prev.jobs / diff) * 1000) : 0;
          return { ...prev, execTime: execStr, rps: rps };
        });
      }, 100);
      
      const response: string = await invoke('run_fuzzer', { args });
      clearInterval(timerInterval);`
);

fs.writeFileSync('App.tsx', code);
