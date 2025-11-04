import re
import os
import time
import datetime
from typing import Generator, List, Dict, Optional, Pattern, Callable
from collections import defaultdict, Counter
from pathlib import Path

class AdvancedLogReader:
    """
    Advanced log file reader with filtering, analysis, and monitoring capabilities
    """
    
    def __init__(self, filename: str, encoding: str = 'utf-8'):
        """
        Initialize log reader
        
        Args:
            filename: Path to log file
            encoding: File encoding
        """
        self.filename = filename
        self.encoding = encoding
        self._validate_file()
        
        # Common log patterns
        self.log_patterns = {
            'timestamp': r'\d{4}-\d{2}-\d{2}[\sT]\d{2}:\d{2}:\d{2}',
            'log_level': r'(INFO|ERROR|WARNING|DEBUG|CRITICAL)',
            'ip_address': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'url': r'https?://[^\s]+',
            'number': r'\b\d+\b'
        }
    
    def _validate_file(self):
        """Validate that the file exists and is readable"""
        if not os.path.exists(self.filename):
            raise FileNotFoundError(f"Log file '{self.filename}' not found")
        
        if not os.path.isfile(self.filename):
            raise ValueError(f"'{self.filename}' is not a file")
        
        # Check if file is readable
        try:
            with open(self.filename, 'r', encoding=self.encoding):
                pass
        except PermissionError:
            raise PermissionError(f"No permission to read '{self.filename}'")
        except UnicodeDecodeError as e:
            raise ValueError(f"Encoding error: {e}. Try different encoding.")
    
    def simple_reader(self) -> Generator[str, None, None]:
        """
        Basic generator that yields lines one by one
        """
        with open(self.filename, 'r', encoding=self.encoding) as file:
            for line in file:
                yield line.rstrip('\n\r')
    
    def filter_by_keyword(self, keyword: str, 
                         case_sensitive: bool = False) -> Generator[str, None, None]:
        """
        Filter lines containing specific keyword
        
        Args:
            keyword: Keyword to search for
            case_sensitive: Whether search should be case sensitive
        """
        if not case_sensitive:
            keyword = keyword.lower()
        
        for line in self.simple_reader():
            if not case_sensitive:
                search_line = line.lower()
            else:
                search_line = line
            
            if keyword in search_line:
                yield line
    
    def filter_by_level(self, log_levels: List[str]) -> Generator[str, None, None]:
        """
        Filter lines by log level
        
        Args:
            log_levels: List of log levels to include (e.g., ['ERROR', 'WARNING'])
        """
        levels_pattern = '|'.join(log_levels)
        pattern = rf'\b({levels_pattern})\b'
        
        for line in self.simple_reader():
            if re.search(pattern, line, re.IGNORECASE):
                yield line
    
    def filter_by_regex(self, pattern: str, 
                       flags: int = 0) -> Generator[str, None, None]:
        """
        Filter lines using regular expressions
        
        Args:
            pattern: Regex pattern to match
            flags: Regex flags
        """
        compiled_pattern = re.compile(pattern, flags)
        
        for line in self.simple_reader():
            if compiled_pattern.search(line):
                yield line
    
    def filter_by_custom(self, filter_func: Callable[[str], bool]) -> Generator[str, None, None]:
        """
        Filter lines using a custom function
        
        Args:
            filter_func: Function that takes a line and returns True/False
        """
        for line in self.simple_reader():
            if filter_func(line):
                yield line
    
    def tail_log(self, n_lines: int = 10, 
                follow: bool = False, 
                interval: float = 1.0) -> Generator[str, None, None]:
        """
        Tail log file (similar to Unix tail command)
        
        Args:
            n_lines: Number of last lines to show
            follow: Continue watching for new lines
            interval: Polling interval in seconds when following
        """
        # First, get last n_lines
        lines = []
        try:
            with open(self.filename, 'r', encoding=self.encoding) as file:
                # Efficient way to get last n lines
                file.seek(0, os.SEEK_END)
                file_size = file.tell()
                block_size = 1024
                lines_found = 0
                block_number = -1
                
                while lines_found < n_lines and abs(block_number * block_size) < file_size:
                    file.seek(block_number * block_size, os.SEEK_END)
                    data = file.read(block_size)
                    lines_found += data.count('\n')
                    block_number -= 1
                
                file.seek(0)
                lines = file.readlines()[-n_lines:]
        except Exception as e:
            print(f"Error reading file: {e}")
            return
        
        for line in lines:
            yield line.rstrip('\n\r')
        
        # Follow mode
        if follow:
            print(f"Following log file: {self.filename} (Ctrl+C to stop)")
            try:
                with open(self.filename, 'r', encoding=self.encoding) as file:
                    # Go to end of file
                    file.seek(0, os.SEEK_END)
                    
                    while True:
                        line = file.readline()
                        if line:
                            yield line.rstrip('\n\r')
                        else:
                            time.sleep(interval)
            except KeyboardInterrupt:
                print("\nStopped following log file")
    
    def parse_log_entry(self, line: str) -> Dict[str, str]:
        """
        Parse a log entry into structured data
        """
        entry = {
            'raw': line,
            'timestamp': None,
            'level': None,
            'message': line,
            'ip_address': None,
            'url': None
        }
        
        # Extract timestamp
        timestamp_match = re.search(self.log_patterns['timestamp'], line)
        if timestamp_match:
            entry['timestamp'] = timestamp_match.group()
            entry['message'] = line[timestamp_match.end():].strip()
        
        # Extract log level
        level_match = re.search(self.log_patterns['log_level'], line)
        if level_match:
            entry['level'] = level_match.group()
        
        # Extract IP address
        ip_match = re.search(self.log_patterns['ip_address'], line)
        if ip_match:
            entry['ip_address'] = ip_match.group()
        
        # Extract URL
        url_match = re.search(self.log_patterns['url'], line)
        if url_match:
            entry['url'] = url_match.group()
        
        return entry

class LogAnalyzer:
    """
    Advanced log analysis utilities
    """
    
    def __init__(self, log_reader: AdvancedLogReader):
        self.reader = log_reader
    
    def get_statistics(self) -> Dict:
        """
        Generate comprehensive log statistics
        """
        stats = {
            'total_lines': 0,
            'levels': Counter(),
            'errors_by_hour': Counter(),
            'unique_ips': set(),
            'line_lengths': [],
            'start_time': None,
            'end_time': None
        }
        
        for line in self.reader.simple_reader():
            stats['total_lines'] += 1
            stats['line_lengths'].append(len(line))
            
            # Parse entry for detailed analysis
            entry = self.reader.parse_log_entry(line)
            
            # Count log levels
            if entry['level']:
                stats['levels'][entry['level']] += 1
            
            # Track unique IPs
            if entry['ip_address']:
                stats['unique_ips'].add(entry['ip_address'])
            
            # Analyze timestamps for errors
            if entry['level'] == 'ERROR' and entry['timestamp']:
                try:
                    # Extract hour from timestamp
                    hour = entry['timestamp'].split()[1].split(':')[0]
                    stats['errors_by_hour'][hour] += 1
                except (IndexError, AttributeError):
                    pass
            
            # Track time range
            if entry['timestamp']:
                if not stats['start_time'] or entry['timestamp'] < stats['start_time']:
                    stats['start_time'] = entry['timestamp']
                if not stats['end_time'] or entry['timestamp'] > stats['end_time']:
                    stats['end_time'] = entry['timestamp']
        
        # Convert sets to counts for JSON serialization
        stats['unique_ip_count'] = len(stats['unique_ips'])
        stats['unique_ips'] = list(stats['unique_ips'])
        
        # Calculate average line length
        if stats['line_lengths']:
            stats['avg_line_length'] = sum(stats['line_lengths']) / len(stats['line_lengths'])
        else:
            stats['avg_line_length'] = 0
        
        return stats
    
    def find_errors_with_context(self, context_lines: int = 2) -> Generator[Dict, None, None]:
        """
        Find errors with surrounding context lines
        """
        buffer = []
        
        for line in self.reader.simple_reader():
            buffer.append(line)
            
            # Keep only recent lines in buffer
            if len(buffer) > context_lines * 2 + 1:
                buffer.pop(0)
            
            # Check if current line is an error
            if 'ERROR' in line.upper():
                entry = {
                    'error_line': line,
                    'context_before': buffer[:-1][-context_lines:] if len(buffer) > 1 else [],
                    'context_after': []
                }
                
                # Get lines after error
                for _ in range(context_lines):
                    try:
                        next_line = next(self.reader.simple_reader())
                        entry['context_after'].append(next_line)
                        buffer.append(next_line)
                    except StopIteration:
                        break
                
                yield entry
    
    def generate_report(self) -> str:
        """
        Generate a comprehensive log analysis report
        """
        stats = self.get_statistics()
        
        report = []
        report.append("=" * 60)
        report.append("LOG FILE ANALYSIS REPORT")
        report.append("=" * 60)
        report.append(f"File: {self.reader.filename}")
        report.append(f"Total lines: {stats['total_lines']:,}")
        report.append(f"Time range: {stats['start_time'] or 'N/A'} to {stats['end_time'] or 'N/A'}")
        report.append("")
        
        report.append("LOG LEVEL DISTRIBUTION:")
        for level, count in stats['levels'].most_common():
            percentage = (count / stats['total_lines']) * 100
            report.append(f"  {level:8s}: {count:6d} ({percentage:5.1f}%)")
        
        report.append("")
        report.append(f"Unique IP addresses: {stats['unique_ip_count']}")
        report.append(f"Average line length: {stats['avg_line_length']:.1f} characters")
        
        if stats['errors_by_hour']:
            report.append("")
            report.append("ERRORS BY HOUR:")
            for hour, count in sorted(stats['errors_by_hour'].items()):
                report.append(f"  {int(hour):02d}:00 - {int(count):3d} errors")
        
        return '\n'.join(report)

# Utility functions
def create_sample_log_file(filename: str = "sample_server.log", num_entries: int = 100):
    """
    Create a realistic sample log file for testing
    """
    log_levels = ['INFO', 'ERROR', 'WARNING', 'DEBUG']
    messages = [
        "User login successful",
        "Database connection established",
        "Cache hit for key",
        "Processing request from",
        "File upload completed",
        "Memory usage normal",
        "Backup job started",
        "Email sent successfully",
        "API call completed",
        "Configuration loaded"
    ]
    
    error_messages = [
        "Database connection failed",
        "User authentication error",
        "File not found",
        "Permission denied",
        "Timeout occurred",
        "Memory allocation failed",
        "Network unreachable",
        "Disk space low",
        "Invalid input format",
        "Service unavailable"
    ]
    
    ips = ["192.168.1.1", "10.0.0.5", "172.16.0.10", "192.168.0.100"]
    
    with open(filename, 'w') as f:
        base_time = datetime.datetime.now() - datetime.timedelta(hours=24)
        
        for i in range(num_entries):
            # Vary log levels
            if i % 20 == 0:
                level = 'ERROR'
                message = f"{error_messages[i % len(error_messages)]} for user_{i}"
            elif i % 15 == 0:
                level = 'WARNING'
                message = f"High load detected on server {i % 5}"
            elif i % 25 == 0:
                level = 'DEBUG'
                message = f"Debug info: iteration {i}, value={i * 3.14}"
            else:
                level = 'INFO'
                message = f"{messages[i % len(messages)]} user_{i}"
            
            # Add IP address occasionally
            if i % 7 == 0:
                message += f" from {ips[i % len(ips)]}"
            
            # Add URL occasionally
            if i % 9 == 0:
                message += f" at https://api.example.com/v1/endpoint/{i}"
            
            timestamp = base_time + datetime.timedelta(minutes=i*5)
            log_entry = f"{timestamp.strftime('%Y-%m-%d %H:%M:%S')} [{level}] {message}\n"
            f.write(log_entry)

def demo_basic_usage():
    """Demonstrate basic log reader functionality"""
    print("=== BASIC LOG READER DEMO ===")
    
    # Create sample log file
    sample_file = "demo_server.log"
    create_sample_log_file(sample_file, 50)
    
    reader = AdvancedLogReader(sample_file)
    
    print("\n1. All ERROR lines:")
    error_count = 0
    for error_line in reader.filter_by_level(['ERROR']):
        print(f"  {error_line}")
        error_count += 1
        if error_count >= 5:  # Limit output for demo
            print("  ... (more errors)")
            break
    
    print("\n2. Lines containing 'user':")
    user_count = 0
    for user_line in reader.filter_by_keyword('user'):
        print(f"  {user_line}")
        user_count += 1
        if user_count >= 3:
            break
    
    print("\n3. Last 5 lines of log:")
    for line in reader.tail_log(5):
        print(f"  {line}")

def demo_advanced_features():
    """Demonstrate advanced log analysis features"""
    print("\n=== ADVANCED LOG ANALYSIS ===")
    
    sample_file = "analysis_demo.log"
    create_sample_log_file(sample_file, 200)
    
    reader = AdvancedLogReader(sample_file)
    analyzer = LogAnalyzer(reader)
    
    print("\n1. Log Statistics:")
    stats = analyzer.get_statistics()
    print(f"   Total lines: {stats['total_lines']}")
    print(f"   Log levels: {dict(stats['levels'])}")
    print(f"   Unique IPs: {stats['unique_ip_count']}")
    
    print("\n2. Comprehensive Report:")
    print(analyzer.generate_report())
    
    print("\n3. Errors with context:")
    error_count = 0
    for error_context in analyzer.find_errors_with_context(1):
        print(f"  Context before: {error_context['context_before']}")
        print(f"  ERROR: {error_context['error_line']}")
        print(f"  Context after: {error_context['context_after']}")
        print("  " + "-" * 40)
        error_count += 1
        if error_count >= 2:
            break

def demo_real_time_monitoring():
    """Demonstrate real-time log monitoring"""
    print("\n=== REAL-TIME LOG MONITORING ===")
    
    # Create a log file that we'll monitor
    monitor_file = "monitor.log"
    
    # Start with some initial content
    with open(monitor_file, 'w') as f:
        f.write("2024-01-01 10:00:00 [INFO] Monitoring started\n")
    
    reader = AdvancedLogReader(monitor_file)
    
    print("Starting log monitor (will run for 15 seconds)...")
    print("Open another terminal and run:")
    print(f"  echo '$(date) [ERROR] Something went wrong' >> {monitor_file}")
    print()
    
    start_time = time.time()
    lines_processed = 0
    
    try:
        # Use tail with follow mode
        for line in reader.tail_log(5, follow=True, interval=0.5):
            if time.time() - start_time > 15:  # Run for 15 seconds
                break
            
            # Parse and analyze the line
            entry = reader.parse_log_entry(line)
            lines_processed += 1
            
            # Color code based on log level
            if entry['level'] == 'ERROR':
                print(f"🚨 \033[91m{line}\033[0m")  # Red for errors
            elif entry['level'] == 'WARNING':
                print(f"⚠️  \033[93m{line}\033[0m")  # Yellow for warnings
            else:
                print(f"📝 {line}")
    
    except KeyboardInterrupt:
        print("\nMonitoring stopped by user")
    
    print(f"\nProcessed {lines_processed} lines during monitoring")

def interactive_log_explorer():
    """Interactive log file explorer"""
    print("\n=== INTERACTIVE LOG EXPLORER ===")
    
    filename = input("Enter log file path (or press Enter for sample): ").strip()
    
    if not filename:
        filename = "interactive_demo.log"
        create_sample_log_file(filename, 100)
        print(f"Created sample log file: {filename}")
    
    try:
        reader = AdvancedLogReader(filename)
        analyzer = LogAnalyzer(reader)
        
        while True:
            print("\n" + "="*50)
            print("LOG EXPLORER OPTIONS:")
            print("1. Show statistics")
            print("2. Search by keyword")
            print("3. Filter by log level")
            print("4. Search with regex")
            print("5. Tail log file")
            print("6. Show errors with context")
            print("7. Generate full report")
            print("8. Quit")
            
            choice = input("\nEnter your choice (1-8): ").strip()
            
            if choice == '1':
                stats = analyzer.get_statistics()
                print(f"\nTotal lines: {stats['total_lines']}")
                print("Log level distribution:")
                for level, count in stats['levels'].most_common():
                    print(f"  {level}: {count}")
            
            elif choice == '2':
                keyword = input("Enter keyword to search: ").strip()
                case_sensitive = input("Case sensitive? (y/n): ").strip().lower() == 'y'
                limit = int(input("Max results to show: ").strip() or "10")
                
                print(f"\nSearching for '{keyword}':")
                count = 0
                for line in reader.filter_by_keyword(keyword, case_sensitive):
                    print(f"  {line}")
                    count += 1
                    if count >= limit:
                        print(f"  ... (showing first {limit} results)")
                        break
                print(f"Found {count} matches")
            
            elif choice == '3':
                print("Log levels: INFO, ERROR, WARNING, DEBUG")
                levels_input = input("Enter levels (comma-separated): ").strip()
                levels = [level.strip().upper() for level in levels_input.split(',')]
                limit = int(input("Max results to show: ").strip() or "10")
                
                print(f"\nFiltering by levels: {levels}")
                count = 0
                for line in reader.filter_by_level(levels):
                    print(f"  {line}")
                    count += 1
                    if count >= limit:
                        print(f"  ... (showing first {limit} results)")
                        break
                print(f"Found {count} matches")
            
            elif choice == '4':
                pattern = input("Enter regex pattern: ").strip()
                limit = int(input("Max results to show: ").strip() or "10")
                
                print(f"\nSearching with pattern: {pattern}")
                count = 0
                try:
                    for line in reader.filter_by_regex(pattern):
                        print(f"  {line}")
                        count += 1
                        if count >= limit:
                            print(f"  ... (showing first {limit} results)")
                            break
                    print(f"Found {count} matches")
                except re.error as e:
                    print(f"Invalid regex pattern: {e}")
            
            elif choice == '5':
                n_lines = int(input("Number of lines to tail: ").strip() or "10")
                follow = input("Follow mode? (y/n): ").strip().lower() == 'y'
                
                print(f"\nLast {n_lines} lines:")
                for line in reader.tail_log(n_lines, follow=follow):
                    print(f"  {line}")
            
            elif choice == '6':
                context = int(input("Context lines: ").strip() or "2")
                limit = int(input("Max errors to show: ").strip() or "3")
                
                print(f"\nErrors with {context} lines of context:")
                count = 0
                for error_ctx in analyzer.find_errors_with_context(context):
                    print(f"\nContext before: {error_ctx['context_before']}")
                    print(f"ERROR: {error_ctx['error_line']}")
                    print(f"Context after: {error_ctx['context_after']}")
                    count += 1
                    if count >= limit:
                        break
            
            elif choice == '7':
                print("\n" + analyzer.generate_report())
            
            elif choice == '8':
                print("Goodbye!")
                break
            
            else:
                print("Invalid choice. Please enter 1-8.")
                
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    # Run demonstrations
    demo_basic_usage()
    demo_advanced_features()
    demo_real_time_monitoring()
    
    # Uncomment to try interactive mode
    # interactive_log_explorer()
    
    # Cleanup sample files
    sample_files = ["demo_server.log", "analysis_demo.log", "monitor.log", "interactive_demo.log"]
    for file in sample_files:
        if os.path.exists(file):
            os.remove(file)
            print(f"Cleaned up: {file}")