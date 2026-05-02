# Cyber Port Scanner & Attack Detector

A powerful web application that performs comprehensive port scanning and vulnerability analysis on target websites. Built with Next.js, featuring real-time port scanning, attack vector detection, and security analysis.

## 🔥 Key Features

- **Advanced Port Scanning**
  - TCP connect scanning on 40+ common ports
  - Real-time response time measurement
  - DNS resolution and host fingerprinting
  - Non-intrusive scanning methodology

- **Attack Vector Analysis**
  - Comprehensive attack pattern database
  - Service-specific vulnerability detection
  - Critical security flaw identification
  - Detailed remediation recommendations

- **Security Analysis**
  - HTTP security header validation
  - HTTPS enforcement checks
  - Mixed content detection
  - Outdated library identification

- **Modern Tech Stack**
  - Next.js 15 with App Router
  - React 19 with TypeScript
  - Tailwind CSS with dark theme
  - Lucide React icons

## 🚀 Quick Start

### Prerequisites

- Node.js 18+ or Bun runtime
- No database required (standalone application)
- No API keys needed

### Installation

```bash
# Install dependencies
npm install

# Start development server
npm run dev
```

The application will be available at `http://localhost:3000`

## 📚 Usage Notes

- **Non-intrusive scanning**: Uses TCP connect method, no aggressive probing
- **Comprehensive analysis**: Scans 40+ common ports with attack vector mapping
- **Real-time results**: Live scanning progress with response time measurement
- **Security focused**: Identifies critical vulnerabilities and provides remediation

## 🛠️ Development Commands

```bash
# Run development server with turbo
npm run dev

# Build for production
npm run build

# Start production server
npm run start

# Lint code
npm run lint

# Format code
npm run format
```

## 🔒 Security Features

- **Port Scanning Engine**: Custom TCP scanner with timeout handling
- **Vulnerability Database**: 40+ services with attack vectors and mitigations
- **Security Headers**: Comprehensive HTTP security header analysis
- **Modern UI**: Responsive dark theme with real-time updates

## 🎯 Supported Services

The scanner identifies and analyzes these services:
- **Web Services**: HTTP/HTTPS, alternate ports
- **Databases**: MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch
- **Remote Access**: SSH, RDP, VNC, Telnet
- **Mail Services**: SMTP, POP3, IMAP (secure and insecure)
- **Enterprise**: LDAP, SMB, RPC, WebLogic
- **Development**: Docker API, Jupyter, SonarQube

## 📝 License

See [LICENSE](LICENSE) for more information.

---

Built with ❤️ using Next.js, TypeScript, and Tailwind CSS
