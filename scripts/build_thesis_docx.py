"""Assemble the full CyberFluxAI Thesis (.docx) and report chapter/total word counts."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, List

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt, RGBColor

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scripts.thesis.ch1_intro import build_chapter_1
from scripts.thesis.ch2_literature import build_chapter_2
from scripts.thesis.ch3_math import build_chapter_3
from scripts.thesis.ch4_methodology import build_chapter_4
from scripts.thesis.ch5_results import build_chapter_5
from scripts.thesis.ch6_conclusions_refs_appendix import build_chapter_6_and_backmatter

THESIS_ASSETS = ROOT_DIR / "thesis_assets"
PAPER_ASSETS = ROOT_DIR / "paper_assets"
OUT_DOCX = ROOT_DIR / "CyberFluxAI_Thesis.docx"


def count_doc_words(doc: Document) -> int:
    words: List[str] = []
    for p in doc.paragraphs:
        words.extend(p.text.split())
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                words.extend(cell.text.split())
    return len(words)


def main() -> None:
    doc = Document()
    for sec in doc.sections:
        sec.top_margin = Inches(1.0)
        sec.bottom_margin = Inches(1.0)
        sec.left_margin = Inches(1.25)
        sec.right_margin = Inches(1.0)

    # Title Cover Page
    p_cov = doc.add_paragraph()
    p_cov.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cov.paragraph_format.space_before = Pt(60)
    p_cov.paragraph_format.space_after = Pt(18)
    rc = p_cov.add_run(
        "CYBERFLUXAI: A GENAI-POWERED SYSTEM FOR RAPID AND EXPLAINABLE CYBERSECURITY INCIDENT RESPONSE"
    )
    rc.bold = True
    rc.font.name = "Times New Roman"
    rc.font.size = Pt(18)
    rc.font.color.rgb = RGBColor(0x0B, 0x3C, 0x6D)

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_sub.paragraph_format.space_after = Pt(24)
    rs = p_sub.add_run("A Thesis Submitted in Partial Fulfillment of the Requirements for the Degree")
    rs.italic = True
    rs.font.name = "Times New Roman"
    rs.font.size = Pt(12)

    p_abs_h = doc.add_paragraph()
    p_abs_h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_abs_h.paragraph_format.space_before = Pt(12)
    p_abs_h.paragraph_format.space_after = Pt(6)
    rah = p_abs_h.add_run("ABSTRACT")
    rah.bold = True
    rah.font.name = "Times New Roman"
    rah.font.size = Pt(13)

    p_abs = doc.add_paragraph()
    p_abs.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p_abs.paragraph_format.line_spacing = 1.3
    ra = p_abs.add_run(
        "The rapid evolution of cyber threats, coupled with the increasing volume and complexity of security events, has made timely and effective cybersecurity incident response a critical challenge for modern organizations. Conventional incident response approaches often depend on manual log analysis, fragmented security tools, and the expertise of security analysts, leading to delayed investigations, increased operational workload, and difficulties in understanding complex attack scenarios. To address these challenges, this thesis proposes CyberFluxAI: A GenAI-Powered System for Rapid and Explainable Cybersecurity Incident Response, an intelligent framework designed to assist security analysts in identifying, investigating, and responding to cybersecurity incidents through Generative Artificial Intelligence (GenAI). The system integrates dual-mode Random Forest intrusion detection on UNSW-NB15 network flows and host telemetry, baseline-marginal Explainable AI (XAI) feature attributions, domain-adapted SecureBERT 2.0 Named Entity Recognition, two-stage Retrieval-Augmented Generation (RAG) over MITRE ATT&CK, NIST SP 800-61, CISA KEV, and Sigma playbooks, Foundation-Sec-8B reasoning, programmatic citation verification, YAML policy guardrails, Human-in-the-Loop (HITL) validation, and SHA-256 hash-chained audit logging. Empirical evaluation on 35,069 unseen UNSW-NB15 test flows demonstrates 95.01% accuracy, 93.58% precision, 99.50% recall, 96.45% F1-score, and 0.9936 ROC-AUC alongside 1.00 RAG Recall@3 and 100% citation faithfulness."
    )
    ra.font.name = "Times New Roman"
    ra.font.size = Pt(11)
    doc.add_page_break()

    counts: Dict[str, int] = {}
    prev = count_doc_words(doc)

    build_chapter_1(doc, THESIS_ASSETS, PAPER_ASSETS)
    cur = count_doc_words(doc)
    counts["Chapter 1"] = cur - prev
    prev = cur

    build_chapter_2(doc)
    cur = count_doc_words(doc)
    counts["Chapter 2"] = cur - prev
    prev = cur

    build_chapter_3(doc, THESIS_ASSETS, PAPER_ASSETS)
    cur = count_doc_words(doc)
    counts["Chapter 3"] = cur - prev
    prev = cur

    build_chapter_4(doc, THESIS_ASSETS, PAPER_ASSETS)
    cur = count_doc_words(doc)
    counts["Chapter 4"] = cur - prev
    prev = cur

    build_chapter_5(doc, THESIS_ASSETS, PAPER_ASSETS)
    cur = count_doc_words(doc)
    counts["Chapter 5"] = cur - prev
    prev = cur

    build_chapter_6_and_backmatter(doc, THESIS_ASSETS)
    cur = count_doc_words(doc)
    counts["Ch6 + Refs + Appendices"] = cur - prev

    doc.save(str(OUT_DOCX))
    print("Saved:", OUT_DOCX)
    print("Chapter word counts:", counts)
    print("Total word count:", cur)
    print("Images embedded:", len(doc.inline_shapes))


if __name__ == "__main__":
    main()
