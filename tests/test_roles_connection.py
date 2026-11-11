
from auditor.aws_session import create_aws_session, get_aws_identity
from auditor.collector.roles import collect_iam_roles


def main():
    session = create_aws_session()

    identity = get_aws_identity(session)

    print("Connected AWS account:", identity["Account"])
    print("Starting IAM role collection...")

    report = collect_iam_roles(session)

    print("Total IAM roles:", report["total_roles"])
    print("Collection complete:", report["complete"])

    for role in report["roles"]:
        print(
            f"Role: {role['role_name']} | "
            f"Attached policies: {len(role['attached_policies'])} | "
            f"Inline policies: {len(role['inline_policy_names'])} | "
            f"Permissions boundary: "
            f"{bool(role['permissions_boundary'])}"
        )

        for error in role["collection_errors"]:
            print("  Collection warning:", error)

    for error in report["collection_errors"]:
        print("Collection error:", error)


if __name__ == "__main__":
    main()
