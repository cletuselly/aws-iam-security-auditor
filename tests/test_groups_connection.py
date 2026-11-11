
from auditor.aws_session import create_aws_session, get_aws_identity
from auditor.collector.groups import collect_iam_groups


def main():
    session = create_aws_session()

    identity = get_aws_identity(session)

    print("Connected AWS account:", identity["Account"])
    print("Starting IAM group collection...")

    report = collect_iam_groups(session)

    print("Total IAM groups:", report["total_groups"])
    print("Collection complete:", report["complete"])

    for group in report["groups"]:
        print(
            f"Group: {group['group_name']} | "
            f"Users: {len(group['users'])} | "
            f"Attached policies: {len(group['attached_policies'])} | "
            f"Inline policies: {len(group['inline_policy_names'])}"
        )

        for error in group["collection_errors"]:
            print("  Collection warning:", error)

    for error in report["collection_errors"]:
        print("Collection error:", error)


if __name__ == "__main__":
    main()
