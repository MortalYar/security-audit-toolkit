import os
import re
import time
import json

class AuditFinding:
    def __init__(self,severity, title, description, source):
        self.severity = severity
        self.title = title
        self.description = description
        self.source = source
    
    def to_dict(self):
        return{
            'severity': self.severity,
            'title': self.title,
            'description': self.description,
            'source': self.source
        }
    
    def report(self):
        return f"[{self.severity}] {self.title} - {self.description}"
    
class BaseScanner:
    def __init__(self, name):
        self.name = name
        self.findings = []
    
    def add_finding(self, severity, title, description):
        af = AuditFinding(severity, title, description, source = self.name)
        self.findings.append(af)
    
    def get_findings(self):
        return self.findings
    
    def scan(self):
        raise NotImplementedError

class HeaderScanner(BaseScanner):
    
    def __init__(self):
        super().__init__("headers") 
        self.rules = {
            "X-Frame-Options": "HIGH",
            "X-Content-Type-Options": "HIGH",
            "Strict-Transport-Security": "HIGH",
            "Content-Security-Policy": "HIGH",
            "Referrer-Policy": "MEDIUM",
        }
    
    def scan(self, headers):
        for header, severity in self.rules.items():
            if header not in headers:
                self.add_finding(severity, "Missing header", f"{header} not set")
        if "Server" in headers:
            self.add_finding("MEDIUM", "Information Disclosure", f"Server header reveals info: {headers['Server']}")
        if "Strict-Transport-Security" in headers:
            if "includeSubDomains" not in headers["Strict-Transport-Security"]:
                self.add_finding("LOW", "Weak HSTS", "HSTS missing includeSubDomains")

class SecretScanner(BaseScanner):
    def __init__(self, target_dir):
        super().__init__("secrets")
        self.target_dir = target_dir
        self.count = 0
        self.rules = [
            {
                "id": "HARDCODED_PASSWORD",
                "severity": "HIGH",
                "pattern": r'(?i)(?:password|passwd|pwd)\s*=\s*["\'][^"\']+["\']'
            },
            {
                "id": "API_KEY",
                "severity": "HIGH",
                "pattern": r'(?i)(?:api[_-]?key|api[_-]?token)\s*=\s*["\'][^"\']+["\']'
            },
            {
                "id": "AWS_ACCESS_KEY",
                "severity": "CRITICAL",
                "pattern": r'AKIA[0-9A-Z]{16}'
            },
        ]

    def scan(self):
        for filename in os.listdir(self.target_dir):
            filepath = os.path.join(self.target_dir, filename)
            if os.path.isfile(filepath):
                self.count += 1
                self.scan_file(filepath)

    def scan_file(self,filepath):
        with open(filepath, "r") as f:
            line_number = 0
            for line in f:
                line_number+=1
                for rule in self.rules:
                    result = re.search(rule['pattern'], line)
                    if result:
                        match = result.group()
                        self.add_finding(rule["severity"], rule["id"], f"Found in {filepath}:{line_number} — {match}")

class LogAnalyzer(BaseScanner):
    def __init__(self, filepath):
        super().__init__("logs")
        self.filepath = filepath
    
    def scan(self):
        counts = {}
        with open(self.filepath, "r") as f:
            for line in f:
                if "Failed login" in line:
                    ip = line.split()[5]
                    if ip in counts:
                        counts[ip] += 1
                    else:
                        counts[ip] = 1
        for ip in counts:
            if counts[ip] > 3:
                self.add_finding("HIGH", "Brute Force", f"IP {ip} — {counts[ip]} failed attempts")
            if 2 <= counts[ip] <=3:
                self.add_finding("MEDIUM", "Suspicious Activity", f"IP {ip} — {counts[ip]} failed attempts")

def timer(func):
    def wrapper(*args, **kwargs):
        start = time.time() 
        result = func(*args, **kwargs)
        elapsed = time.time() - start
        print(f"{func.__name__} took {round(elapsed, 3)}s")
        return result
    return wrapper

class SecurityAuditor:
    def __init__(self, target_name):
        self.target_name = target_name
        self.all_findings = []
    
    @timer
    def run(self, headers, code_dir, log_file):
        # 1. HeaderScanner
        try:
            hs = HeaderScanner()
            hs.scan(headers)
            self.all_findings.extend(hs.get_findings())
        except Exception as e:
            print(f"HeaderScanner failed: {e}")
        # 2. SecretScanner
        try:
            ss = SecretScanner(code_dir)
            ss.scan()
            self.all_findings.extend(ss.get_findings())
        except Exception as e:
            print(f"SecretScanner failed: {e}")
        # 3. LogAnalyzer
        try:
            la = LogAnalyzer(log_file)
            la.scan()
            self.all_findings.extend(la.get_findings())
        except Exception as e:
            print(f"LogAnalyzer failed: {e}")

    def print_report(self):
        count_crit = 0
        count_high = 0
        count_medium = 0
        count_low = 0
        for f in self.all_findings:
            if f.severity == "CRITICAL":
                count_crit += 1
            if f.severity == "HIGH":
                count_high += 1
            if f.severity == "MEDIUM":
                count_medium += 1
            if f.severity == "LOW":
                count_low += 1
        # Напечатай:
        # === Security Audit Report: <target_name> ===
        # Total findings: <количество>
        # CRITICAL: <сколько>  HIGH: <сколько>  MEDIUM: <сколько>  LOW: <сколько>
        # потом каждый finding через f.report()
        print(f"""
=== Security Audit Report: {self.target_name} ===
Total findings: {len(self.all_findings)}
CRITICAL: {count_crit}  HIGH: {count_high}  MEDIUM: {count_medium}  LOW: {count_low}
""")
        
        for f in self.all_findings:
            print(f.report())
    
    def save_report(self, filepath):
        # Собери словарь:
        # {"target": self.target_name, "total": количество, "findings": [список to_dict()]}
        # Сохрани через json.dump
        findings_list = []
        for f in self.all_findings:
            findings_list.append(f.to_dict())
        report_dict = {
            "target": self.target_name,
            "total": len(self.all_findings),
            "findings":findings_list
        }
        with open(filepath, "w") as f:
            json.dump(report_dict, f, indent=2)

auditor = SecurityAuditor("MyCompany Web App")
auditor.run(
    headers={"Server": "nginx/1.19", "Strict-Transport-Security": "max-age=86400"},
    code_dir="test_project",
    log_file="auth.log"
)
auditor.print_report()
auditor.save_report("report.json")