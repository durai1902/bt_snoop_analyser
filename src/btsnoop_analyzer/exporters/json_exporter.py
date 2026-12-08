import json

from . import common
from .csv_exporter import issue_record, statistics_tables


def export_packets(capture, packets, path, include_keys=False, mask_values=False, progress=None):
    """Streamed, so the size of the export is not limited by memory."""
    header = {"capture": capture.reader.path.name, "keys_included": include_keys,
              "attribute_values_masked": mask_values}
    with common.output(capture, path) as stream:
        stream.write(json.dumps(header)[:-1] + ', "packets": [')
        for n, i in enumerate(packets):
            common.tick(progress, n, len(packets))
            row = common.record(capture, int(i), include_keys, mask_values)
            data, pdu = row.pop("_data"), row.pop("_pdu")
            row["fields"], errors = common.field_tree(capture, int(i), data, pdu, include_keys)
            if errors:
                row["errors"] = errors
            stream.write(("," if n else "") + "\n" + json.dumps(row))
        stream.write("\n]}\n")


def export_statistics(capture, path):
    tables = {title: [dict(zip(table.headers, row[1:])) for row in table.rows]
              for title, table in statistics_tables(capture)}
    with common.output(capture, path) as stream:
        json.dump(tables, stream, indent=2)


def export_issues(capture, issues, path):
    with common.output(capture, path) as stream:
        json.dump([issue_record(capture, i) for i in issues], stream, indent=2)
