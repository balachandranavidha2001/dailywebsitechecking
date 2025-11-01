import gspread
from google.oauth2.service_account import Credentials
import requests
from datetime import datetime
import time
import dns.resolver
from urllib.parse import urlparse
import re
import whois
from dateutil import parser as date_parser
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart


class GoogleSheetWebsiteChecker:
    def __init__(self, spreadsheet_url, credentials_file):
        self.spreadsheet_url = spreadsheet_url
        self.setup_google_sheets(credentials_file)

        # --- EMAIL CONFIGURATION ---
        self.email_config = {
            "sender": "kingmakerbalu756@gmail.com",
            "password": "agptrxqjdkdftfiw",
            "smtp_server": "smtp.gmail.com",
            "smtp_port": 587,
            "recipient": "kingmakerbalu756@gmail.com, madhu.keyblocks@gmail.com"
        }

    def setup_google_sheets(self, credentials_file):
        scope = [
            'https://www.googleapis.com/auth/spreadsheets',
            'https://www.googleapis.com/auth/drive'
        ]
        creds = Credentials.from_service_account_file(credentials_file, scopes=scope)
        self.client = gspread.authorize(creds)
        self.sheet = self.client.open_by_url(self.spreadsheet_url).sheet1

    def send_email_alert(self, recipient, subject, message):
        try:
            sender_email = self.email_config["sender"]
            sender_password = self.email_config["password"]
            smtp_server = self.email_config["smtp_server"]
            smtp_port = self.email_config["smtp_port"]

            msg = MIMEMultipart()
            msg["From"] = sender_email
            msg["To"] = recipient
            msg["Subject"] = subject
            msg.attach(MIMEText(message, "plain"))

            with smtplib.SMTP(smtp_server, smtp_port) as server:
                server.starttls()
                server.login(sender_email, sender_password)
                server.send_message(msg)

            print(f"    📧 Email alert sent to {recipient}")
        except Exception as e:
            print(f"    ⚠️ Failed to send email alert: {e}")

    def extract_domain(self, url):
        try:
            if not url or str(url).strip() == '':
                return None

            url = str(url).strip()
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url

            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path.split('/')[0]

            if domain.startswith('www.'):
                domain = domain[4:]

            return domain
        except:
            return None

    def get_domain_whois_info(self, url):
        try:
            domain = self.extract_domain(url)
            if not domain:
                return None, None, None, False, "Invalid domain"

            print(f"    Fetching WHOIS data for: {domain}")
            w = whois.whois(domain)

            def extract_date(date_field):
                if date_field is None:
                    return None
                if isinstance(date_field, list):
                    date_field = next((d for d in date_field if d is not None), None)
                    if date_field is None:
                        return None
                if isinstance(date_field, str):
                    try:
                        return date_parser.parse(date_field).strftime('%Y-%m-%d')
                    except:
                        return None
                if isinstance(date_field, datetime):
                    return date_field.strftime('%Y-%m-%d')
                return None

            registered_on = extract_date(w.creation_date or getattr(w, 'created', None))
            expires_on = extract_date(w.expiration_date or getattr(w, 'registry_expiry_date', None))
            updated_on = extract_date(w.updated_date or getattr(w, 'last_updated', None))

            print(f"    Registered: {registered_on}, Expires: {expires_on}, Updated: {updated_on}")

            is_expired = False
            if expires_on:
                try:
                    expiry_date = date_parser.parse(expires_on)
                    is_expired = expiry_date < datetime.now()
                except:
                    pass

            return registered_on, expires_on, updated_on, is_expired, None

        except Exception as e:
            error_msg = str(e).lower()
            if any(k in error_msg for k in ['no match', 'not found', 'no entries']):
                return None, None, None, True, "Domain Not Registered"
            if any(k in error_msg for k in ['timeout', 'rate limit']):
                return None, None, None, False, "WHOIS Query Timeout"
            return None, None, None, False, f"WHOIS Lookup Failed: {str(e)[:50]}"

    def check_domain_status(self, url):
        try:
            parsed = urlparse(url if url.startswith('http') else f'https://{url}')
            domain = parsed.netloc or parsed.path.split('/')[0]
            dns.resolver.resolve(domain, 'A')
            return True, None
        except dns.resolver.NXDOMAIN:
            return False, 'Domain Expired or Not Found'
        except dns.resolver.NoAnswer:
            return False, 'DNS Configuration Issue'
        except dns.resolver.Timeout:
            return False, 'DNS Timeout - Domain Issue'
        except Exception:
            return False, 'Domain Resolution Failed'

    def check_suspended_or_resource_issues(self, content, status_code):
        content_lower = content.lower()
        suspension_keywords = [
            'account suspended', 'hosting suspended', 'site suspended',
            'this account has been suspended', 'service suspended'
        ]
        if any(k in content_lower for k in suspension_keywords):
            return True, 'Account Suspended - Hosting Issue'

        hosting_issues = [
            'server error', 'database connection error',
            'internal server error', 'service temporarily unavailable'
        ]
        if any(k in content_lower for k in hosting_issues):
            return True, 'Server Configuration Error'

        if '404 not found' in content_lower:
            return True, 'Page Not Found'

        return False, None

    def check_website(self, url, timeout=120):
        if not url or str(url).strip() == '':
            return 'No URL', None, 'URL Not Found'
        try:
            url = str(url).strip()
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url

            domain_valid, dns_error = self.check_domain_status(url)
            if not domain_valid:
                return 'Not Working', None, dns_error

            headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}
            response = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True, verify=True)
            content = response.text

            if response.status_code >= 500:
                return 'Not Working', response.status_code, 'Server Error'
            elif response.status_code == 404:
                return 'Not Working', response.status_code, 'Page Not Found'

            has_issues, issue_description = self.check_suspended_or_resource_issues(content, response.status_code)
            if has_issues:
                return 'Not Working', response.status_code, issue_description
            return 'Working', response.status_code, None

        except requests.exceptions.Timeout:
            return 'Not Working', None, 'Request Timeout'
        except requests.exceptions.SSLError:
            return 'Not Working', None, 'SSL Certificate Error'
        except requests.exceptions.ConnectionError:
            return 'Not Working', None, 'Connection Error'
        except Exception:
            return 'Not Working', None, 'Unexpected Error'

    def check_all_websites(self):
        all_data = self.sheet.get_all_values()
        headers = all_data[0]
        col_map = {header.strip(): i + 1 for i, header in enumerate(headers)}

        print(f"Initial headers found: {headers}")

        output_columns = [
            'Status', 'Last Checked', 'Problem Details',
            'Domain Registered On', 'Domain Expires On', 'Domain Updated On', 'Days Until Expiry'
        ]

        start_col_index = 10
        columns_added = False
        for i, col_name in enumerate(output_columns):
            if col_name not in col_map:
                next_col_index = start_col_index + i
                print(f"Adding column '{col_name}' at position {next_col_index}")
                self.sheet.update_cell(1, next_col_index, col_name)
                columns_added = True
                time.sleep(1)

        if columns_added:
            print("Refreshing column mapping...")
            time.sleep(2)
            headers = self.sheet.row_values(1)
            col_map = {header.strip(): i + 1 for i, header in enumerate(headers)}

        url_col = col_map.get('URL') or col_map.get('url')
        client_col = col_map.get('Client') or col_map.get('client')
        if not url_col or not client_col:
            print("Error: 'URL' and/or 'Client' column not found.")
            return

        total_sites = len(all_data) - 1
        working_count = failed_count = skipped_count = 0

        print(f"\nStarting website checks at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("=" * 80)

        for row_num in range(2, len(all_data) + 1):
            try:
                url = self.sheet.cell(row_num, url_col).value
                client = self.sheet.cell(row_num, client_col).value

                if not url or str(url).strip() == '':
                    print(f"\n[{row_num-1}/{total_sites}] Skipped - No URL")
                    skipped_count += 1
                    continue

                print(f"\n[{row_num-1}/{total_sites}] Checking: {client or 'N/A'} ({url})")

                registered_on, expires_on, updated_on, is_expired, _ = self.get_domain_whois_info(url)

                days_until_expiry = "-"
                if expires_on:
                    try:
                        expiry_date = date_parser.parse(expires_on)
                        delta = (expiry_date - datetime.now()).days
                        days_until_expiry = delta
                        print(f"    📅 Days until expiry: {days_until_expiry}")
                    except:
                        days_until_expiry = "-"

                if is_expired:
                    status = 'Not Working'
                    error = 'Domain Expired'
                else:
                    status, _, error = self.check_website(url)

                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                # --- Update Google Sheet ---
                self.sheet.update_cell(row_num, col_map['Status'], status)
                self.sheet.update_cell(row_num, col_map['Last Checked'], timestamp)
                self.sheet.update_cell(row_num, col_map['Problem Details'], error if error else '-')
                self.sheet.update_cell(row_num, col_map['Domain Registered On'], registered_on or '-')
                self.sheet.update_cell(row_num, col_map['Domain Expires On'], expires_on or '-')
                self.sheet.update_cell(row_num, col_map['Domain Updated On'], updated_on or '-')
                self.sheet.update_cell(row_num, col_map['Days Until Expiry'], str(days_until_expiry))

                # --- 🆕 EMAIL ALERTS ---
                if isinstance(days_until_expiry, int) and 0 <= days_until_expiry <= 10:
                    subject = f"⚠️ Domain Expiry Alert: {client or url}"
                    message = (
                        f"Dear Team,\n\n"
                        f"The domain '{url}' will expire in {days_until_expiry} days.\n"
                        f"Expiry Date: {expires_on}\n\n"
                        f"Please renew it immediately.\n\n"
                        f"Regards,\nBalachandra (Jr. Web Developer)"
                    )
                    self.send_email_alert(self.email_config["recipient"], subject, message)

                # 🆕 Send alert if site is not working or error exists
                if status == 'Not Working':
                    subject = f"🚨 Website Down Alert: {client or url}"
                    message = (
                        f"Dear Team,\n\n"
                        f"The website '{url}' is currently NOT WORKING.\n"
                        f"Issue: {error}\n"
                        f"Checked On: {timestamp}\n\n"
                        f"Please investigate immediately.\n\n"
                        f"Regards,\nBalachandra (Jr. Web Developer)"
                    )
                    self.send_email_alert(self.email_config["recipient"], subject, message)

                # --- Counters ---
                if status == 'Working':
                    working_count += 1
                else:
                    failed_count += 1

                time.sleep(2)

            except Exception as e:
                print(f"    ❌ Error processing row {row_num}: {e}")
                timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                self.sheet.update_cell(row_num, col_map['Status'], 'Error')
                self.sheet.update_cell(row_num, col_map['Last Checked'], timestamp)
                self.sheet.update_cell(row_num, col_map['Problem Details'], f'Error: {str(e)[:50]}')

        print("\n" + "=" * 80)
        print("CHECK COMPLETED!")
        print("=" * 80)
        print(f"Total: {total_sites}, Working: {working_count}, Failed: {failed_count}, Skipped: {skipped_count}")
        print("=" * 80)


if __name__ == "__main__":
    SPREADSHEET_URL = "https://docs.google.com/spreadsheets/d/1iDTxaLUSh7maFe-LnfGgSzvEuDQcFtyyb6ZAMqPg-QY/edit?gid=0#gid=0"
    CREDENTIALS_FILE = r"C:\Users\balac\OneDrive\Desktop\credentials\credentials.json"

    try:
        print("Initializing Website Checker...")
        print("=" * 80)
        checker = GoogleSheetWebsiteChecker(SPREADSHEET_URL, CREDENTIALS_FILE)
        checker.check_all_websites()
    except Exception as e:
        print(f"\nCritical Error: {e}")
        print("Ensure:")
        print("1. Google Service Account created")
        print("2. Sheet shared with service account email")
        print("3. Required packages installed:")
        print("   pip install dnspython gspread google-auth-oauthlib requests python-whois python-dateutil")
