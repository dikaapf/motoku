"""Pembuat PDF undangan untuk location tracker.

PDF ini sengaja transparan: tautan yang disertakan adalah tautan tracking
sendiri, dan tulisan di dalamnya menyebutkan bahwa lokasi perangkat akan
dicatat saat tautan dibuka dan izin lokasi diberikan.
"""

from io import BytesIO

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen import canvas

ACCENT = HexColor('#b02a37')
MUTED = HexColor('#555555')
LIGHT = HexColor('#f2f2f2')

MARGIN = 20 * mm
CONTENT_WIDTH = A4[0] - (2 * MARGIN)


def _wrap(text, font, size, width):
    return simpleSplit(text or '', font, size, width)


def _draw_lines(canv, lines, x, y, width, font='Helvetica', size=11, leading=None, color=None):
    leading = leading or size * 1.35
    for line in lines:
        if y < 35 * mm:
            canv.showPage()
            y = A4[1] - 30 * mm
        if color is not None:
            canv.setFillColor(color)
        canv.setFont(font, size)
        canv.drawString(x, y, line)
        y -= leading
    return y


def build_invitation_pdf(*, title, date, time, place, organizer, link, label=''):
    """Kembalikan PDF undangan dalam bentuk bytes."""
    buffer = BytesIO()
    canv = canvas.Canvas(buffer, pagesize=A4, pageCompression=0)
    width, height = A4
    left = MARGIN
    right = width - MARGIN
    y = height - 32 * mm

    # Batas atas
    canv.setFillColor(ACCENT)
    canv.rect(0, height - 14 * mm, width, 14 * mm, stroke=0, fill=1)

    canv.setFillColor(HexColor('#ffffff'))
    canv.setFont('Helvetica-Bold', 10)
    canv.drawString(left, height - 9.5 * mm, 'MOTOKU  /  LOCATION TRACKER')

    # Judul
    y = height - 40 * mm
    canv.setFillColor(MUTED)
    canv.setFont('Helvetica', 10)
    canv.drawString(left, y, 'UNDANGAN')
    y -= 10 * mm

    canv.setFillColor(HexColor('#111111'))
    canv.setFont('Helvetica-Bold', 22)
    for line in _wrap(title, 'Helvetica-Bold', 22, CONTENT_WIDTH)[:2]:
        canv.drawString(left, y, line)
        y -= 11 * mm
    y -= 4 * mm

    canv.setStrokeColor(HexColor('#cccccc'))
    canv.setLineWidth(0.8)
    canv.line(left, y, right, y)
    y -= 12 * mm

    canv.setFillColor(HexColor('#222222'))
    canv.setFont('Helvetica', 11)
    intro = 'Kami undang Anda untuk mengikuti acara kumpul bersama. Mohon kehadiran Anda.'
    y = _draw_lines(canv, _wrap(intro, 'Helvetica', 11, CONTENT_WIDTH), left, y, CONTENT_WIDTH)
    y -= 6 * mm

    # Detail acara
    rows = [
        ('Hari/Tanggal', date),
        ('Waktu', time),
        ('Tempat', place),
    ]
    if organizer:
        rows.append(('Pengirim', organizer))

    canv.setFont('Helvetica-Bold', 10)
    for label, value in rows:
        canv.setFillColor(ACCENT)
        canv.drawString(left, y, label.upper())
        canv.setFillColor(HexColor('#222222'))
        canv.setFont('Helvetica', 11)
        lines = _wrap(value or '-', 'Helvetica', 11, CONTENT_WIDTH - 45 * mm)
        for i, line in enumerate(lines):
            canv.drawString(left + 45 * mm, y, line)
            if i < len(lines) - 1:
                y -= 5.5 * mm
        y -= 11 * mm
    y -= 4 * mm

    # Kotak tautan
    box_height = 30 * mm
    if y - box_height < 45 * mm:
        canv.showPage()
        y = height - 30 * mm

    canv.setFillColor(LIGHT)
    canv.rect(left, y - box_height + 10 * mm, CONTENT_WIDTH, box_height, stroke=0, fill=1)
    canv.setStrokeColor(HexColor('#dddddd'))
    canv.rect(left, y - box_height + 10 * mm, CONTENT_WIDTH, box_height, stroke=1, fill=0)

    canv.setFillColor(ACCENT)
    canv.setFont('Helvetica-Bold', 9)
    canv.drawString(left + 6 * mm, y - 8 * mm, 'TAUTAN UNDANGAN / KEHADIRAN')

    link_x = left + 6 * mm
    link_width = CONTENT_WIDTH - 12 * mm
    link_lines = _wrap(link, 'Helvetica', 8.5, link_width)
    link_y = y - 16 * mm
    canv.setFillColor(HexColor('#0b5cad'))
    canv.setFont('Helvetica', 8.5)
    for line in link_lines:
        canv.drawString(link_x, link_y, line)
        link_y -= 5 * mm

    # Buat tautan bisa diklik
    top = y - 8 * mm
    bottom = link_y + 3 * mm
    canv.linkURL(link, (left + 4 * mm, bottom, right - 4 * mm, top), relative=0, thickness=0)

    y = y - box_height - 10 * mm

    # Catatan transparan
    note = ('Catatan: tautan ini menghubungi pemandu lokasi (location tracker). '
            'Saat kamu membukanya dan memberi izin akses lokasi, posisi perangkat '
            'kamu akan dicatat untuk keperluan verifikasi kehadiran.')
    canv.setFillColor(MUTED)
    canv.setFont('Helvetica', 9)
    y = _draw_lines(canv, _wrap(note, 'Helvetica', 9, CONTENT_WIDTH), left, y, CONTENT_WIDTH, size=9, color=MUTED)

    # Footer
    canv.setStrokeColor(HexColor('#dddddd'))
    canv.line(left, 22 * mm, right, 22 * mm)
    canv.setFillColor(MUTED)
    canv.setFont('Helvetica', 8)
    canv.drawString(left, 15 * mm, 'Motoku Location Tracker')
    if label:
        canv.drawRightString(right, 15 * mm, label[:60])

    canv.save()
    return buffer.getvalue()
