"""Smoke-test the Docker image under the same user and PATH as workspace commands."""

from io import BytesIO
from subprocess import check_output

from docx import Document
from openpyxl import Workbook, load_workbook
from PIL import Image, ImageFont


def main() -> None:
    font = ImageFont.truetype(
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 32, index=2
    )
    if font.getname()[0] != "Noto Sans CJK SC":
        raise RuntimeError("Expected the Simplified Chinese face of Noto Sans CJK")
    label = "申请立户"
    if len({bytes(font.getmask(char)) for char in label}) != len(set(label)):
        raise RuntimeError("Chinese characters rendered as duplicate glyphs")

    graph = f'digraph {{ node [fontname="Noto Sans CJK SC"]; "{label}" -> "登记" }}'
    png = check_output(["dot", "-Tpng"], input=graph.encode())
    with Image.open(BytesIO(png)) as image:
        image.verify()

    document = Document()
    document.add_picture(BytesIO(png))
    output = BytesIO()
    document.save(output)
    if len(Document(output).inline_shapes) != 1:
        raise RuntimeError("Missing inline diagram in DOCX")

    workbook = Workbook()
    workbook.active.append([label])
    output = BytesIO()
    workbook.save(output)
    if load_workbook(output).active["A1"].value != label:
        raise RuntimeError("Chinese text did not round-trip through XLSX")


if __name__ == "__main__":
    main()
