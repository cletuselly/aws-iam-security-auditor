
from auditor.aws_session import create_aws_session, get_aws_identity
from auditor.collector.credentials import collect_credential_report


def main():
    session = create_aws_session()

    identity = get_aws_identity(session)

    print("Connected AWS account:", identity["Account"])
    print("Starting IAM credential report collection...")

    report = collect_credential_report(session)

    print("Total credential records:", report["total_credentials"])
    print("Collection complete:", report["complete"])

    for credential in report["credentials"]:
        print(
            f"User: {credential.get('user', 'N/A')} | "
            f"MFA active: {credential.get('mfa_active', 'N/A')} | "
            f"Password enabled: "
            f"{credential.get('password_enabled', 'N/A')} | "
            f"Access key 1 active: "
            f"{credential.get('access_key_1_active', 'N/A')} | "
            f"Access key 2 active: "
            f"{credential.get('access_key_2_active', 'N/A')}"
        )

    for error in report["collection_errors"]:
        print("Collection error:", error)


if __name__ == "__main__":
    main()
