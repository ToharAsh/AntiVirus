import os
import time
import requests

API_KEY = "bea99090ad7f2a00a5dc305f6185509aeaf29d5215635586aabecb3a1b707ee1"

VT_UPLOAD_URL = "https://www.virustotal.com/api/v3/files"
VT_ANALYSIS_URL = "https://www.virustotal.com/api/v3/analyses/{}"

HEADERS = {"x-apikey": API_KEY}


def upload_file_to_virustotal(file_path):
    try:
        with open(file_path, "rb") as f:
            files = {"file": (os.path.basename(file_path), f)}
            response = requests.post(VT_UPLOAD_URL, headers=HEADERS, files=files)
        if response.status_code != 200:
            return None
        data = response.json()
        return data["data"]["id"]
    except:
        return None


def get_analysis_report(analysis_id):
    try:
        for _ in range(10):
            response = requests.get(VT_ANALYSIS_URL.format(analysis_id), headers=HEADERS)
            if response.status_code == 200:
                data = response.json()
                if data["data"]["attributes"]["status"] == "completed":
                    return data
            time.sleep(3)
        return None
    except:
        return None


def summarize_report(report):
    try:
        stats = report["data"]["attributes"].get("stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        if malicious == 0 and suspicious == 0:
            return "File is clean and safe"
        else:
            return "File is NOT clean and safe"
    except:
        return "Could not analyze scan report"


def scan_file(file_path):
    analysis_id = upload_file_to_virustotal(file_path)
    if not analysis_id:
        return "Upload error"
    report = get_analysis_report(analysis_id)
    if not report:
        return "Scan report error"
    return summarize_report(report)


def _scan_recursive(current_folder, results):
    try:
        for item in os.listdir(current_folder):
            full_path = os.path.join(current_folder, item)
            if os.path.isfile(full_path):
                summary = scan_file(full_path)
                results.append({"path": full_path, "summary": summary})
            elif os.path.isdir(full_path):
                _scan_recursive(full_path, results)
    except:
        pass


def scan_folder(folder_path):
    results = []
    _scan_recursive(folder_path, results)
    return results
