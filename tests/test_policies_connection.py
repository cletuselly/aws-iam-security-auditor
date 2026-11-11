
from auditor.aws_session import create_aws_session, get_aws_identity
from auditor.collector.policies import collect_iam_policies


def main():
    session = create_aws_session()

    identity = get_aws_identity(session)

    print("Connected AWS account:", identity["Account"])
    print("Starting IAM policy collection...")

    report = collect_iam_policies(session)

    print("Total IAM policies:", report["total_policies"])
    print("Collection complete:", report["complete"])

    for policy in report["policies"]:
        print(
            f"Policy: {policy['policy_name']} | "
            f"Type: {policy['policy_type']} | "
            f"Attachments: {policy['attachment_count']} | "
            f"Default version: {policy['default_version_id']}"
        )

        for error in policy["collection_errors"]:
            print("  Collection warning:", error)

    for error in report["collection_errors"]:
        print("Collection error:", error)


if __name__ == "__main__":
    main()
