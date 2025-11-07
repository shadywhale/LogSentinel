# 🛠️ LogSentinel: SOC Log Triage Sandbox

A fully responsive log analysis tool built for SOC analysts, DFIR workflows and security engineers. It simulates and tunes alerting logic by parsing diverse log formats, detecting and flagging suspicious IPs based on failure frequency thresholding and providing immediate triage summaries.

## 🎯 Live Demo

- [LogSentinel](https://logsentinel.netlify.app/) on Netlify.
- To help you explore the app, I've included mock logs right here in the repository - mock-clf.log, mock-custom.log, mock-json.log and mock-syslog.log.
  
LogSentinel Static Laptop View

![LogSentinel Static Laptop View](/LogSentinel/media/logsentinel-static-laptop-view.png)

LogSentinel Search Laptop View

![LogSentinel Search Laptop View](/LogSentinel/media/logsentinel-search-laptop-view.png)

LogSentinel Analysis Laptop View

![LogSentinel Analysis Laptop View](/LogSentinel/media/logsentinel-analysis-laptop-view.png)

LogSentinel Status Laptop View

![LogSentinel Status Laptop View](/LogSentinel/media/logsentinel-status-laptop-view.png)

LogSentinel Search Mobile View

![LogSentinel Search Mobile View](/LogSentinel/media/logsentinel-search-mobile-view.png)

LogSentinel Analysis Mobile View

![LogSentinel Analysis Mobile View](/LogSentinel/media/logsentinel-analysis-mobile-view.png)


## 🧰 Tech Stack

- ***Frontend***: HTML5, Tailwind CSS, Vanilla JavaScript
- ***Parsing Logic***: Regex-based extractors, modular JS functions
- ***Security***: Output sanitization, prototype pollution defense
- ***Deployment***: Hosted on Netlify
- ***License***: MIT License

## 🔍 Key Features

- ✅ Dynamic file upload: Accepts .log and .txt files up to 5MB
- ✅ Prototype pollution defense: Blocks malicious JSON structures
- ✅ Multi-format parsing: Supports CLF, syslog, JSON and custom logs
- ✅ Status code mapping: Tracks HTTP codes per IP for forensic insight
- ✅ Modular architecture: Easy to extend with new formats or flag logic
- ✅ Heuristic-Based Alerting: Flags potential malicious activity (failures/successes) using defined keyword heuristics.
- ✅ Custom Threshold Tuning: Highlights IPs exceeding a configurable failure frequency threshold, simulating SIEM alert triage.
- ✅ Output Sanitization: Escapes all rendered output using escapeHTML() to prevent Cross-Site Scripting (XSS) vulnerabilities.

## 🧠 How It Works

1. User uploads or pastes logs
2. Selects format (custom, clf, syslog or json)
3. Sets alert threshold
4. Clicks “Run Analysis”
5. Engine parses each line:
    - Extracts IP
    - Flags failures/successes
    - Maps status codes
    - Handles unknowns gracefully
6. Results rendered with Tailwind-styled alerts and summaries

## 📦 How to Use

1. Clone or download the repo
2. Open `index.html` in your browser
3. Upload a log file or paste logs manually
4. Set your alert threshold and click "Run Analysis"

## 🧪 Sample Use Cases

- Detect brute-force attempts from SRC=IP logs
- Triage Apache logs with CLF format
- Analyze JSON logs from cloud services
- Flag suspicious IPs exceeding alert threshold
- Visualize status code distribution per IP

## 👨‍💻 Author

***shadywhale*** – SOC workflow optimizer, DFIR toolsmith and modular architecture enthusiast. Passionate about building triage engines that empower analysts to detect threats faster and smarter.

## 🌐 Explore My Security Toolkit

- [LogRecon](https://logrecon.netlify.app/) on Netlify

- [LogRecon](https://github.com/shadywhale/LogRecon/) on Github 

- [dfir-analyzer](https://dfir-analyzer.vercel.app/) on Vercel

- [dfir-analyzer](https://github.com/shadywhale/dfir-analyzer) on Github

