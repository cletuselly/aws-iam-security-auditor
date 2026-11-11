
from auditor.aws_session import create_aws_session, get_aws_identity
from auditor.collector.access_keys import collect_iam_access_keys


def main():
    session = create_aws_session()

    identity = get_aws_identity(session)

    print("Connected AWS account:", identity["Account"])
    print("Starting IAM access key collection...")

    report = collect_iam_access_keys(session)

    print("Total access keys:", report["total_access_keys"])
    print("Collection complete:", report["complete"])

    for key in report["access_keys"]:
        print(
            f"User: {key['username']} | "
            f"Status: {key['status']} | "
            f"Created: {key['created_at']} | "
            f"Last used: {key['last_used_date']} | "
            f"Service: {key['last_used_service']} | "
            f"Region: {key['last_used_region']}"
        )

        for error in key["collection_errors"]:
            print("  Collection warning:", error)

    for error in report["collection_errors"]:
        print("Collection error:", error)


if __name__ == "__main__":
    main()
