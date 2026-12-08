"""Quickstart example for emir-upi."""

from emir_upi import compute_lei_check_digits, validate_lei


def main() -> None:
    prefix18 = "5493001KJTIIGC8Y1R"
    lei = prefix18 + compute_lei_check_digits(prefix18)
    print(f"LEI: {lei} | Valid: {validate_lei(lei)}")


if __name__ == "__main__":
    main()
