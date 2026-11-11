
from auditor.aws_session import (
    create_aws_session,
    get_aws_identity,
)
from auditor.collector.users import collect_iam_users


def main():
    session = create_aws_session()

    identity = get_aws_identity(session)

    print("Connected AWS account:", identity["Account"])
    print("Starting IAM user collection...")

    report = collect_iam_users(session)

    print("Total IAM users:", report["total_users"])
    print("Collection complete:", report["complete"])

    for user in report["users"]:
        print(
            f"User: {user['username']} | "
            f"MFA devices: {len(user['mfa_devices'])} | "
            f"Access keys: {len(user['access_keys'])} | "
            f"Groups: {len(user['groups'])}"
        )

        for error in user["collection_errors"]:
            print("  Collection warning:", error)

    for error in report["collection_errors"]:
        print("Collection error:", error)


if __name__ == "__main__":
    main()
