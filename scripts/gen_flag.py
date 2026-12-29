import secrets


def main() -> None:
    flag = f"DMI{{ns3_fw24_ov3rr1d3_{secrets.token_hex(8)}}}"
    print(flag)

if __name__ == "__main__":
    main()