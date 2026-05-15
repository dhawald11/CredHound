import os
from typing import Generator

from patterns import compile_patterns, SKIP_EXTENSIONS

# Max file size to download and scan (5 MB)
MAX_FILE_SIZE = 5 * 1024 * 1024

# S3 object key extensions that are worth scanning
TEXT_EXTENSIONS = {
    ".py", ".js", ".ts", ".sh", ".bash", ".rb", ".go", ".java", ".php",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".config",
    ".env", ".properties", ".xml", ".tf", ".tfvars", ".hcl",
    ".txt", ".md", ".sql", ".csv",
    "",  # no extension
}


def _scan_content(content: str, location: str, compiled_patterns) -> list[dict]:
    findings = []
    for line_num, line in enumerate(content.splitlines(), 1):
        for name, pattern, severity in compiled_patterns:
            if pattern.search(line):
                findings.append({
                    "source":   "s3",
                    "location": location,
                    "line":     line_num,
                    "type":     name,
                    "severity": severity,
                    "snippet":  line.strip()[:120],
                })
    return findings


def scan(
    bucket: str,
    prefix: str = "",
    profile: str | None = None,
    compiled_patterns=None,
) -> Generator[dict, None, None]:
    """
    Scan an S3 bucket for credentials.

    bucket:  S3 bucket name
    prefix:  optional key prefix to limit the scan
    profile: AWS profile name (falls back to env/default credential chain)
    """
    try:
        import boto3
        from botocore.exceptions import ClientError, NoCredentialsError
    except ImportError:
        raise RuntimeError("boto3 not installed. Run: pip install boto3")

    if compiled_patterns is None:
        compiled_patterns = compile_patterns()

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    s3 = session.client("s3")

    paginator = s3.get_paginator("list_objects_v2")
    pages = paginator.paginate(Bucket=bucket, Prefix=prefix)

    try:
        for page in pages:
            for obj in page.get("Contents", []):
                key = obj["Key"]
                size = obj.get("Size", 0)

                ext = os.path.splitext(key)[1].lower()
                if ext in SKIP_EXTENSIONS or ext not in TEXT_EXTENSIONS:
                    continue
                if size == 0 or size > MAX_FILE_SIZE:
                    continue

                location = f"s3://{bucket}/{key}"
                try:
                    response = s3.get_object(Bucket=bucket, Key=key)
                    content = response["Body"].read().decode("utf-8", errors="ignore")
                except (ClientError, UnicodeDecodeError):
                    continue

                yield from _scan_content(content, location, compiled_patterns)

    except NoCredentialsError:
        raise RuntimeError("No AWS credentials found. Configure via env vars, ~/.aws/credentials, or --profile.")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("NoSuchBucket", "AccessDenied", "403"):
            raise RuntimeError(f"S3 error for bucket '{bucket}': {e.response['Error']['Message']}")
        raise
