# A command-line script with no web framework (VibeScan golden fixture). Never run it.
import argparse


def main():
    parser = argparse.ArgumentParser(description="Count the lines of a file.")
    parser.add_argument("path")
    args = parser.parse_args()
    with open(args.path, encoding="utf-8") as fh:
        print(sum(1 for _ in fh))


if __name__ == "__main__":
    main()
