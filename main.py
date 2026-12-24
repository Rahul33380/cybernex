from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from fastapi import FastAPI

app = FastAPI(
    title="CyberNex API",
    description="CyberNex Backend",
    version="1.0"
)

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
import socket
import ssl
import ipaddress
from datetime import datetime, timezone

app = FastAPI(
    title="CYBERNEX Security API",
    description="Website Security Inspection Platform",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET"],
    allow_headers=["*"],
)


def validate_domain(host):
    host = host.strip().lower().rstrip(".")

    if not host or len(host) > 253:
        raise HTTPException(400, "Invalid domain")

    if any(char in host for char in "/:@?#\\"):
        raise HTTPException(400, "Enter a domain name only")

    try:
        ipaddress.ip_address(host)
        raise HTTPException(400, "Enter a domain name, not an IP")
    except ValueError:
        pass

    try:
        records = socket.getaddrinfo(
            host, 443, type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise HTTPException(400, "Domain could not be resolved")

    addresses = list({record[4][0] for record in records})

    if not addresses:
        raise HTTPException(400, "No IP addresses found")

    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise HTTPException(
                400, "Domain must resolve to public IP addresses"
            )

    return host, addresses


@app.get("/")
def home():
    return {
        "project": "CYBERNEX",
        "status": "Running",
        "message": "Security API is online"
    }


@app.get("/api/tls")
def inspect_tls(host: str = Query(..., min_length=3, max_length=253)):

    host, addresses = validate_domain(host)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    last_error = None

    for address in addresses:
        try:
            with socket.create_connection(
                (address, 443), timeout=10
            ) as raw_socket:

                with context.wrap_socket(
                    raw_socket, server_hostname=host
                ) as secure_socket:

                    cert_der = secure_socket.getpeercert(
                        binary_form=True
                    )

                    cert = x509.load_der_x509_certificate(
                        cert_der
                    )

                    now = datetime.now(timezone.utc)

                    not_before = cert.not_valid_before_utc
                    not_after = cert.not_valid_after_utc

                    if now < not_before:
                        status = "Not Yet Valid"
                    elif now > not_after:
                        status = "Expired"
                    else:
                        status = "Valid"

                    try:
                        san = cert.extensions.get_extension_for_oid(
                            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                        ).value

                        names = san.get_values_for_type(
                            x509.DNSName
                        )

                    except x509.ExtensionNotFound:
                        names = []

                    subject = cert.subject.get_attributes_for_oid(
                        NameOID.COMMON_NAME
                    )

                    issuer = cert.issuer.get_attributes_for_oid(
                        NameOID.ORGANIZATION_NAME
                    )

                    cert_details = {
                        "subject": tuple(
                            ((("commonName", item.value),))
                            for item in subject
                        ),
                        "subjectAltName": tuple(
                            ("DNS", name) for name in names
                        )
                    }

                    try:
                        ssl.match_hostname(
                            cert_details, host
                        )
                        hostname_valid = True

                    except ssl.CertificateError:
                        hostname_valid = False

                    return {
                        "domain": host,
                        "tls_version": secure_socket.version(),
                        "certificate_valid": (
                            status == "Valid" and hostname_valid
                        ),
                        "certificate_status": status,
                        "hostname_valid": hostname_valid,
                        "issuer": (
                            issuer[0].value if issuer else "Unknown"
                        ),
                        "subject": (
                            subject[0].value if subject else "Unknown"
                        ),
                        "issued_at": not_before.isoformat(),
                        "expires_at": not_after.isoformat(),
                        "days_remaining": (
                            not_after - now
                        ).days,
                        "checked_ip": address
                    }

        except Exception as error:
            last_error = str(error)

    raise HTTPException(
        502,
        f"TLS inspection failed: {last_error}"
    )
