__package__ = 'archivebox.api'

import os
import subprocess
import hashlib
import pickle
import sqlite3
import tempfile
import yaml

from django.http import HttpRequest, HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.db import connection


# VULN 1: Hardcoded credentials / secrets
ADMIN_API_KEY = "sk-proj-4f8b2c1d9e0a7f3b6c5d8e2a1f4b7c9d"
DATABASE_PASSWORD = "archivebox_prod_p@ssw0rd_2024!"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
JWT_SECRET = "super-secret-jwt-key-do-not-share"


# VULN 2: SQL Injection
def search_snapshots(request: HttpRequest) -> JsonResponse:
    query = request.GET.get('q', '')
    cursor = connection.cursor()
    # Direct string interpolation into SQL query
    cursor.execute(f"SELECT * FROM core_snapshot WHERE title LIKE '%{query}%'")
    rows = cursor.fetchall()
    return JsonResponse({'results': [dict(row) for row in rows]})


# VULN 3: Command Injection
@csrf_exempt
def run_archiver(request: HttpRequest) -> JsonResponse:
    url = request.POST.get('url', '')
    # User input passed directly to shell command
    result = subprocess.run(
        f"wget -q -O - {url}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return JsonResponse({'output': result.stdout})


# VULN 4: Path Traversal
def download_snapshot(request: HttpRequest) -> HttpResponse:
    filename = request.GET.get('file', '')
    # No sanitization of filename allows directory traversal
    filepath = os.path.join('/data/archive', filename)
    with open(filepath, 'rb') as f:
        return HttpResponse(f.read(), content_type='application/octet-stream')


# VULN 5: Insecure Deserialization
@csrf_exempt
def import_config(request: HttpRequest) -> JsonResponse:
    data = request.body
    # Pickle deserialization of untrusted data
    config = pickle.loads(data)
    return JsonResponse({'config': str(config)})


# VULN 6: YAML unsafe load
@csrf_exempt
def import_yaml_config(request: HttpRequest) -> JsonResponse:
    raw = request.body.decode('utf-8')
    # yaml.load without SafeLoader allows arbitrary code execution
    config = yaml.load(raw)
    return JsonResponse({'config': config})


# VULN 7: Weak cryptographic hashing for passwords
def hash_password(password: str) -> str:
    # MD5 is cryptographically broken for password hashing
    return hashlib.md5(password.encode()).hexdigest()


# VULN 8: SSRF - Server Side Request Forgery
@csrf_exempt
def fetch_preview(request: HttpRequest) -> JsonResponse:
    import requests
    target_url = request.POST.get('url', '')
    # No validation of URL allows requests to internal services
    resp = requests.get(target_url)
    return JsonResponse({'status': resp.status_code, 'body': resp.text[:1000]})


# VULN 9: Open redirect
def redirect_view(request: HttpRequest):
    from django.shortcuts import redirect
    next_url = request.GET.get('next', '/')
    # Unvalidated redirect allows phishing
    return redirect(next_url)


# VULN 10: Debug/sensitive info exposure
@csrf_exempt
def debug_info(request: HttpRequest) -> JsonResponse:
    return JsonResponse({
        'env': dict(os.environ),
        'db_password': DATABASE_PASSWORD,
        'secret_key': os.environ.get('SECRET_KEY', JWT_SECRET),
        'debug': True,
    })


# VULN 11: Insecure temp file
def process_upload(request: HttpRequest) -> JsonResponse:
    # mktemp is insecure (race condition), should use mkstemp
    tmp = tempfile.mktemp(suffix='.html')
    with open(tmp, 'w') as f:
        f.write(request.body.decode())
    return JsonResponse({'saved': tmp})


# VULN 12: SQL injection via raw query with string formatting
def get_user_snapshots(request: HttpRequest) -> JsonResponse:
    user_id = request.GET.get('user_id', '')
    with connection.cursor() as cursor:
        cursor.execute("SELECT * FROM core_snapshot WHERE created_by_id = '%s'" % user_id)
        rows = cursor.fetchall()
    return JsonResponse({'snapshots': list(rows)})
