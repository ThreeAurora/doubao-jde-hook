import pathlib
import sys

import pefile


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: extract_resource.py <pe> <resource_id> <output>")
    source = pathlib.Path(sys.argv[1])
    resource_id = int(sys.argv[2])
    output = pathlib.Path(sys.argv[3])
    pe = pefile.PE(str(source), fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
    )
    for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if entry.id != pefile.RESOURCE_TYPE["RT_RCDATA"]:
            continue
        for item in entry.directory.entries:
            if item.id != resource_id:
                continue
            for language in item.directory.entries:
                data = pe.get_data(language.data.struct.OffsetToData, language.data.struct.Size)
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_bytes(data)
                print(f"wrote {output} bytes={len(data)}")
                return
    raise SystemExit(f"resource {resource_id} not found")


if __name__ == "__main__":
    main()
