"""Generate CyberFluxAI_FrontMatter_TOC.docx following solartableofcontent.pdf structure."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

ROOT_DIR = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT_DIR / "CyberFluxAI_FrontMatter_TOC.docx"

BLACK = RGBColor(0x00, 0x00, 0x00)


def _set_table_borders(table, inside_h: bool = True) -> None:
    tbl_pr = table._tbl.tblPr
    borders = OxmlElement("w:tblBorders")
    edges = ["top", "bottom", "left", "right", "insideV"]
    if inside_h:
        edges.append("insideH")
    for edge in edges:
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "4")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "000000")
        borders.append(el)
    if not inside_h:
        el = OxmlElement("w:insideH")
        el.set(qn("w:val"), "none")
        borders.append(el)
    tbl_pr.append(borders)


def _set_cell_borders(
    cell,
    top: Optional[str] = None,
    bottom: Optional[str] = None,
) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_borders = tc_pr.find(qn("w:tcBorders"))
    if tc_borders is None:
        tc_borders = OxmlElement("w:tcBorders")
        tc_pr.append(tc_borders)
    for edge_name, val in (("top", top), ("bottom", bottom)):
        if val is None:
            continue
        existing = tc_borders.find(qn(f"w:{edge_name}"))
        if existing is not None:
            tc_borders.remove(existing)
        el = OxmlElement(f"w:{edge_name}")
        if val == "none":
            el.set(qn("w:val"), "none")
        else:
            el.set(qn("w:val"), "single")
            el.set(qn("w:sz"), "4")
            el.set(qn("w:space"), "0")
            el.set(qn("w:color"), "000000")
        tc_borders.append(el)


def _set_cell_margins(cell, top: int = 40, bottom: int = 40, left: int = 100, right: int = 100) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = OxmlElement("w:tcMar")
    for side, dxa in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), str(dxa))
        el.set(qn("w:type"), "dxa")
        tc_mar.append(el)
    tc_pr.append(tc_mar)


def _set_row_repeat_header(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tr_pr.append(tbl_header)


def _set_row_cant_split(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    cant_split = OxmlElement("w:cantSplit")
    tr_pr.append(cant_split)


def _set_col_widths(table, widths_in: List[float]) -> None:
    table.autofit = False
    tbl_pr = table._tbl.tblPr
    tbl_layout = OxmlElement("w:tblLayout")
    tbl_layout.set(qn("w:type"), "fixed")
    tbl_pr.append(tbl_layout)
    for row in table.rows:
        for idx, w in enumerate(widths_in):
            row.cells[idx].width = Inches(w)


def _add_page_heading(doc: Document, title: str, page_break: bool = True) -> None:
    if page_break:
        doc.add_page_break()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(12)
    r = p.add_run(title)
    r.bold = True
    r.font.name = "Times New Roman"
    r.font.size = Pt(14)
    r.font.color.rgb = BLACK


def _add_subheading(doc: Document, text: str) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(8)
    r = p.add_run(text)
    r.bold = True
    r.font.name = "Times New Roman"
    r.font.size = Pt(12)
    r.font.color.rgb = BLACK


def _fill_cell(
    cell,
    text: str,
    bold: bool = False,
    align: WD_ALIGN_PARAGRAPH = WD_ALIGN_PARAGRAPH.LEFT,
    left_indent_in: float = 0.0,
    font_size: float = 11.0,
    space_before: float = 1.5,
    space_after: float = 1.5,
    line_spacing: float = 1.15,
) -> None:
    cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
    p = cell.paragraphs[0]
    p.alignment = align
    p.paragraph_format.left_indent = Inches(left_indent_in)
    p.paragraph_format.space_before = Pt(space_before)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = line_spacing
    r = p.add_run(text)
    r.bold = bold
    r.font.name = "Times New Roman"
    r.font.size = Pt(font_size)
    r.font.color.rgb = BLACK


def build_table_of_contents(doc: Document) -> None:
    """Section 1 (Pages 1-3 style): Bordered chapter-grouped Table of Contents."""
    _add_page_heading(doc, "TABLE OF CONTENTS", page_break=False)

    # Tuple format: (level, label, page_range, is_block_start)
    # level: 0 = CHAPTER/Backmatter bold; 1 = X.Y section bold indented; 2 = X.Y.Z regular indented
    toc_entries: List[Tuple[int, str, str, bool]] = [
        # CHAPTER 1
        (0, "CHAPTER 1 : INTRODUCTION", "1-14", True),
        (1, "1.1 Introduction", "1-3", False),
        (1, "1.2 Cyber Threat & Security Operations Landscape", "3-5", False),
        (1, "1.3 Cyber Attack & Incident Response Mechanisms", "5-7", False),
        (1, "1.4 The CyberFluxAI Defense Architecture Paradigm", "7-9", False),
        (1, "1.5 Multi-Modal Telemetry vs. Generative Reasoning Analysis", "9-10", False),
        (1, "1.6 Python, Scikit-Learn & Hugging Face Computational Framework", "10-11", False),
        (1, "1.7 Problem Formulation & Core Research Challenges", "11-12", False),
        (1, "1.8 Aim of the Research", "12-13", False),
        (1, "1.9 Scope and Delimitations of the Research", "13-14", False),

        # CHAPTER 2
        (0, "CHAPTER 2 : LITERATURE SURVEY", "15-36", True),
        (1, "2.1 LITERATURE SURVEY", "15-29", False),
        (1, "2.2 Machine Learning, Transformer & RAG Paradigms in Incident Response", "29", False),
        (2, "2.2.1 Classical Signature and Flow Anomaly Detectors", "29-30", False),
        (2, "2.2.2 Deep Sequence and Transformer Log Analyzers", "30-31", False),
        (2, "2.2.3 Retrieval-Augmented Generation and Faithfulness Verification", "31-32", False),
        (2, "2.2.4 Explainable AI, Human-in-the-Loop and Governed Incident Response", "32", False),
        (1, "2.3 Objectives", "32-33", False),
        (1, "2.4 Summary", "33-34", False),
        (1, "2.5 Organisation of the Thesis", "34-36", False),

        # CHAPTER 3
        (0, "CHAPTER 3 : MATHEMATICAL MODEL OF THE SYSTEM", "37-47", True),
        (1, "3.1 Introduction", "37-38", False),
        (1, "3.2 Proposed System", "38-40", False),
        (1, "3.3 Description of the Mathematical System", "40-41", False),
        (1, "3.4 Mathematical Formulations of the CyberFluxAI System", "41", False),
        (2, "3.4.1 Behavioral and NetFlow Feature Mapping Operator", "41-42", False),
        (2, "3.4.2 Random Forest Ensemble Probability Scoring", "42", False),
        (2, "3.4.3 Baseline-Marginal Feature Attribution (XAI)", "42-43", False),
        (2, "3.4.4 Temporal Multi-Stage Incident Correlation and Aggregation", "43", False),
        (2, "3.4.5 Transformer Token Classification for Cybersecurity IOC Extraction", "43-44", False),
        (2, "3.4.6 Two-Stage Bi-Encoder Retrieval and Cross-Encoder Reranking", "44", False),
        (2, "3.4.7 Conditioned GenAI Synthesis and Programmatic Citation Faithfulness", "44-45", False),
        (2, "3.4.8 Decision Threshold Calibration Under Asymmetric Cost", "45", False),
        (2, "3.4.9 Policy-Based Guardrail Constraint Operator", "45-46", False),
        (2, "3.4.10 Cryptographic Hash-Chained Audit Ledger", "46", False),
        (1, "3.5 Summary", "46-47", False),

        # CHAPTER 4
        (0, "CHAPTER 4 : PROPOSED METHODOLOGY AND IMPLEMENTATION", "48-65", True),
        (1, "4.1 Introduction", "48-49", False),
        (1, "4.2 Selection and Justification of the Proposed Research Methodology", "49", False),
        (2, "4.2.1 The Multi-Domain Telemetry and Knowledge Orthogonality Hypothesis", "49-50", False),
        (2, "4.2.2 Justification of Dual-Mode Random Forest Detection", "50-51", False),
        (2, "4.2.3 Justification of Baseline-Marginal XAI Feature Attribution", "51", False),
        (2, "4.2.4 Justification of SecureBERT 2.0 NER for IOC Extraction", "51-52", False),
        (2, "4.2.5 Justification of Two-Stage Bi-Encoder and Cross-Encoder RAG", "52", False),
        (2, "4.2.6 Justification of Foundation-Sec-8B Reasoning and Citation Verification", "52-53", False),
        (2, "4.2.7 Justification of YAML Policy Guardrails, HITL, and SHA-256 Auditing", "53", False),
        (1, "4.3 System Parameters and Their Relationship with the Proposed Method", "53-54", False),
        (2, "4.3.1 Holistic Parameter Interaction and Architectural Coupling", "54", False),
        (2, "4.3.2 Log Normalization and UNSW-NB15 Schema Parameters", "54", False),
        (2, "4.3.3 Dual-Mode Random Forest and XAI Parameters", "54-55", False),
        (2, "4.3.4 Event Correlation and Multi-Stage Escalation Parameters", "55", False),
        (2, "4.3.5 SecureBERT 2.0 NER and Structural Pattern Parameters", "55", False),
        (2, "4.3.6 Two-Stage RAG Retrieval and Reranking Parameters", "55-56", False),
        (2, "4.3.7 GenAI Reasoning and Citation Verification Parameters", "56", False),
        (2, "4.3.8 Workstation Optimization and Cache-First Loading Parameters", "56", False),
        (2, "4.3.9 Policy Guardrails and Audit Chain Parameters", "56-57", False),
        (1, "4.4 Parametric Analysis Methodology", "57", False),
        (2, "4.4.1 Systematic Sensitivity Framework: OFAT and Degradation Stress Testing", "57", False),
        (2, "4.4.2 Decision Threshold Calibration Sensitivity", "57-58", False),
        (2, "4.4.3 Missing Telemetry Feature Dropout Sensitivity", "58", False),
        (2, "4.4.4 Additive Sensor Noise and Byte/Rate Quantization Sensitivity", "58-59", False),
        (2, "4.4.5 RAG Candidate Pool, Reranking Depth, and Fallback Sensitivity", "59", False),
        (2, "4.4.6 Parametric Operating Ranges and Multi-Factorial Ablation Design", "59-60", False),
        (1, "4.5 Existing Methodology, Proposed Methodology and Methodological Contribution", "60", False),
        (2, "4.5.1 Critical Evaluation of Existing Incident Response Pipelines", "60-61", False),
        (2, "4.5.2 Methodological Contributions of CyberFluxAI", "61-62", False),
        (1, "4.6 Scope, Verification of the Proposed Methodology", "62", False),
        (2, "4.6.1 Operational Boundaries and Attack Modality Coverage", "62-63", False),
        (1, "4.7 Summary", "63-65", False),

        # CHAPTER 5
        (0, "CHAPTER 5 : RESULTS AND DISCUSSION", "66-81", True),
        (1, "5.1 Introduction", "66-69", False),
        (1, "5.2 Empirical Performance Analysis and Robustness Evaluation", "69", False),
        (2, "5.2.1 Empirical Test Performance Metrics and Benchmark Verification", "69-70", False),
        (2, "5.2.2 Diagnostic Confusion Matrix and Comprehensive Error Analysis", "70-71", False),
        (2, "5.2.3 Multi-Stage Enterprise Incident Correlation, ROC-PR, and XAI Walkthrough", "71-73", False),
        (2, "5.2.4 Robustness Stress-Testing Under Telemetry Degradation", "73-75", False),
        (1, "5.3 Comparative Discussion", "75", False),
        (2, "5.3.1 In-Depth Comparative Evaluation Against Baseline Classifiers", "75-77", False),
        (2, "5.3.2 Theoretical Analysis of Multi-Modal Synergy", "77-78", False),
        (1, "5.4 Summary of Results", "78-81", False),

        # CHAPTER 6
        (0, "CHAPTER 6 : CONCLUSIONS AND FUTURE SCOPE", "82-90", True),
        (1, "6.1 Conclusion", "82-86", False),
        (1, "6.2 Future Scope", "86-90", False),

        # REFERENCES & APPENDICES (grouped in final bordered block like reference page 3)
        (0, "REFERENCES", "91-96", True),
        (0, "Appendix A -- Sample Statistical Error Propagation Analysis", "97-98", False),
        (0, "Appendix B -- Sample Experimental Input Data Sheets", "99-101", False),
    ]

    tbl = doc.add_table(rows=len(toc_entries) + 1, cols=2)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(tbl, inside_h=False)

    # Header row
    hdr_row = tbl.rows[0]
    _set_row_repeat_header(hdr_row)
    _set_row_cant_split(hdr_row)
    _set_cell_margins(hdr_row.cells[0], top=60, bottom=60, left=100, right=100)
    _set_cell_margins(hdr_row.cells[1], top=60, bottom=60, left=80, right=80)
    _set_cell_borders(hdr_row.cells[0], top="single", bottom="single")
    _set_cell_borders(hdr_row.cells[1], top="single", bottom="single")
    _fill_cell(hdr_row.cells[0], "", bold=True, font_size=11.0)
    _fill_cell(hdr_row.cells[1], "Page No", bold=True, align=WD_ALIGN_PARAGRAPH.LEFT, font_size=11.0)

    total_rows = len(toc_entries)
    for idx, (lvl, title, pg, is_block_start) in enumerate(toc_entries, start=1):
        row = tbl.rows[idx]
        _set_row_cant_split(row)
        c0, c1 = row.cells[0], row.cells[1]

        is_last = idx == total_rows
        top_b = "single" if is_block_start else "none"
        bot_b = "single" if is_last else "none"
        _set_cell_borders(c0, top=top_b, bottom=bot_b)
        _set_cell_borders(c1, top=top_b, bottom=bot_b)

        pad_top = 75 if is_block_start else 22
        pad_bot = 75 if is_last else 22
        _set_cell_margins(c0, top=pad_top, bottom=pad_bot, left=100, right=100)
        _set_cell_margins(c1, top=pad_top, bottom=pad_bot, left=80, right=80)

        indent = 0.0 if lvl == 0 else (0.25 if lvl == 1 else 0.50)
        is_bold = lvl in (0, 1)
        _fill_cell(
            c0,
            title,
            bold=is_bold,
            align=WD_ALIGN_PARAGRAPH.LEFT,
            left_indent_in=indent,
            font_size=11.0,
            space_before=0.5,
            space_after=0.5,
            line_spacing=1.15,
        )
        _fill_cell(
            c1,
            pg,
            bold=(lvl == 0),
            align=WD_ALIGN_PARAGRAPH.LEFT,
            left_indent_in=0.0,
            font_size=11.0,
            space_before=0.5,
            space_after=0.5,
            line_spacing=1.15,
        )

    _set_col_widths(tbl, [5.45, 1.05])


def _add_clean_grid_table(
    doc: Document,
    headers: List[str],
    rows: List[List[str]],
    col_widths: List[float],
    col_aligns: List[WD_ALIGN_PARAGRAPH],
    bold_col0: bool = False,
    font_size: float = 11.0,
) -> None:
    tbl = doc.add_table(rows=len(rows) + 1, cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(tbl, inside_h=True)

    hdr_row = tbl.rows[0]
    _set_row_repeat_header(hdr_row)
    _set_row_cant_split(hdr_row)
    for c_idx, h in enumerate(headers):
        cell = hdr_row.cells[c_idx]
        _set_cell_margins(cell, top=60, bottom=60, left=90, right=90)
        _fill_cell(cell, h, bold=True, align=col_aligns[c_idx], font_size=font_size)

    for r_idx, row_vals in enumerate(rows, start=1):
        row = tbl.rows[r_idx]
        _set_row_cant_split(row)
        for c_idx, val in enumerate(row_vals):
            cell = row.cells[c_idx]
            _set_cell_margins(cell, top=55, bottom=55, left=90, right=90)
            _fill_cell(
                cell,
                val,
                bold=(bold_col0 and c_idx == 0),
                align=col_aligns[c_idx],
                font_size=font_size,
            )

    _set_col_widths(tbl, col_widths)


def build_list_of_figures(doc: Document) -> None:
    """Section 2 (Page 4 style): LIST OF FIGURES."""
    _add_page_heading(doc, "LIST OF FIGURES", page_break=True)
    rows = [
        ["Fig. 1.1", "Detailed Taxonomy and Categorization Scale for Modern Cyber Attack and Incident Vectors", "4"],
        ["Fig. 1.2", "UNSW-NB15 Attack Volume Spectrum by Operational Categories (N = 119,341 Attack Flows)", "5"],
        ["Fig. 1.3", "Conceptual Classification of Cybersecurity Incident Detection and Response Methodological Paradigms", "8"],
        ["Fig. 1.4", "Architectural Approach to the Designed Dual-Stream CyberFluxAI Framework", "10"],
        ["Fig. 3.1", "Architectural Diagram of the Proposed CyberFluxAI Framework", "38"],
        ["Fig. 3.2", "Formal Mathematical Transformation, Evidence Verification, and Policy-Governed Response Flow", "40"],
        ["Fig. 4.1", "Structural Analysis of Traditional Unimodal SOC/SIEM Pipelines vs. the Proposed CyberFluxAI Approach", "60"],
        ["Fig. 5.1", "Empirical Evaluation Results on Unseen UNSW-NB15 Test Set (N = 35,069): (A) ROC Curve (AUC = 0.9936), (B) Confusion Matrix, and (C) Precision-Recall Curve (AP = 0.9969)", "73"],
        ["Fig. 5.2", "Stress Testing Under Telemetry Degradation: (A) Missing/Dropped Flow Features, (B) Gaussian Sensor Noise, (C) Coarse Byte/Rate Quantization, and (D) Threshold Calibration Trade-Off", "75"],
    ]
    _add_clean_grid_table(
        doc,
        headers=["Figure No.", "Description", "Page No."],
        rows=rows,
        col_widths=[1.10, 4.45, 0.95],
        col_aligns=[WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER],
    )


def build_list_of_tables(doc: Document) -> None:
    """Section 3 (Page 5 style): LIST OF TABLES."""
    _add_page_heading(doc, "LIST OF TABLES", page_break=True)
    rows = [
        ["Table 4.1", "Parametric Sensitivity Variables and Operating Ranges", "60"],
        ["Table 5.1", "Diagnostic Confusion Matrix and Error Distribution Analysis on UNSW-NB15 Test Split (N = 35,069)", "71"],
        ["Table 5.2", "Comparative Analysis Using Identical Held-Out UNSW-NB15 Test Split (N = 35,069)", "76"],
        ["Table B.1", "CyberFluxAI Base-Case Pipeline and Model Parameters", "99"],
        ["Table B.2", "Common Parameters Used in All Evaluations and Stress Tests", "100"],
    ]
    _add_clean_grid_table(
        doc,
        headers=["Table No.", "Description", "Page No."],
        rows=rows,
        col_widths=[1.10, 4.45, 0.95],
        col_aligns=[WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER],
    )


def build_nomenclature(doc: Document) -> None:
    """Section 4 (Page 6 style): NOMENCLATURE AND ABBREVIATIONS."""
    _add_page_heading(doc, "NOMENCLATURE AND ABBREVIATIONS", page_break=True)
    _add_subheading(doc, "Greek Symbols and Roman Notation")
    rows = [
        ["xᵢ", "Fixed-dimensionality numerical feature vector for event i (R⁴⁰ UNSW-NB15; R¹⁰ behavioral)", "--"],
        ["Ord(cₘ)", "Ordinal integer encoding for protocol, service, and connection state categories", "--"],
        ["sbytes", "Source-to-destination network flow byte volume", "bytes"],
        ["dbytes", "Destination-to-source network flow byte volume", "bytes"],
        ["rₑₓբᵢₗ", "Bounded asymmetric outbound-to-inbound data exfiltration ratio (≤ 1000)", "--"],
        ["Iₑₓₜ(ipₛᵣ꜀)", "Binary indicator verifying externally routable source IPv4 address outside RFC 1918", "--"],
        ["M", "Number of decision trees in Random Forest ensemble (120 NetFlow; 160 behavioral)", "trees"],
        ["Tₘ(xᵢ)", "Terminal decision leaf reached by feature vector xᵢ inside the m-th tree", "--"],
        ["c₀", "Benign / Normal baseline traffic class index", "--"],
        ["Sₘₗ(xᵢ)", "Ensemble Random Forest continuous intrusion threat score for event i", "--"],
        ["φⱼ(xᵢ)", "Baseline-marginal XAI attribution measuring contribution of feature j", "--"],
        ["bⱼ", "Reference benign baseline value for feature j (normal-flow median or log mean)", "--"],
        ["Δt", "Temporal sliding window duration for multi-stage event correlation (30 min)", "min"],
        ["Nₘₐₓ", "Maximum correlated events permitted per IncidentBundle (25 events)", "events"],
        ["K꜀ₐₜ(B)", "Set of distinct predicted attack categories within correlated bundle B", "--"],
        ["Sₐgg(B)", "Aggregated multi-stage threat severity score for incident bundle B", "--"],
        ["δₛₜₐgₑ", "Bounded multi-stage escalation bonus based on category diversity (≤ 0.15)", "--"],
        ["hₗ", "Final-layer contextual Transformer embedding of log token l", "--"],
        ["P(tₗ = c | W)", "Softmax entity class probability assigned to token l in tokenized log W", "--"],
        ["Score₁(q, dⱼ)", "Stage-1 SecureBERT 2.0 bi-encoder cosine similarity between query q and chunk dⱼ", "--"],
        ["Score₂(q, dⱼ)", "Stage-2 SecureBERT 2.0 cross-encoder relevance logit over concatenated pair [q; dⱼ]", "--"],
        ["k₁, k₂", "RAG Stage-1 retrieved candidates (15) and Stage-2 reranked passages (5)", "chunks"],
        ["F꜀ᵢₜ(R)", "Programmatic citation faithfulness score verifying evidence grounding in report R", "--"],
        ["τ*", "Calibrated binary decision threshold balancing precision, recall, and F1-score", "--"],
        ["Rₘᵢₙ", "Minimum acceptable attack detection sensitivity target (0.98 on UNSW-NB15)", "--"],
        ["Πₚₒₗᵢ꜀ᵧ(a)", "Deterministic YAML policy guardrail operator over proposed action a", "--"],
        ["Hₜ", "Cryptographic SHA-256 hash-chain digest for SQLite audit ledger entry t", "256-bit"],
        ["p_drop", "Missing telemetry feature dropout rate evaluated under stress testing", "--"],
        ["σ_noise", "Additive Gaussian sensor noise multiplier scaled by feature standard deviation", "--"],
        ["q_step", "Uniform discretization bin step applied to byte and rate counters", "bytes/s"],
        ["TP, TN, FP, FN", "True Positive, True Negative, False Positive, and False Negative flow counts", "flows"],
        ["SE_AUC", "Hanley-McNeil non-parametric standard error of empirical ROC-AUC", "--"],
    ]
    _add_clean_grid_table(
        doc,
        headers=["Symbol", "Description", "Unit"],
        rows=rows,
        col_widths=[1.35, 4.05, 1.10],
        col_aligns=[WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.CENTER],
    )


def build_abbreviation(doc: Document) -> None:
    """Section 5 (Page 7 style): ABBREVIATION."""
    _add_page_heading(doc, "ABBREVIATION", page_break=True)
    _add_subheading(doc, "Abbreviation Full Form")
    rows = [
        ["AI", "Artificial Intelligence"],
        ["API", "Application Programming Interface"],
        ["AUC", "Area Under the Receiver Operating Characteristic Curve"],
        ["BERT", "Bidirectional Encoder Representations from Transformers"],
        ["C2", "Command and Control"],
        ["CI", "Confidence Interval"],
        ["CIDR", "Classless Inter-Domain Routing"],
        ["CISA", "Cybersecurity and Infrastructure Security Agency"],
        ["CPU", "Central Processing Unit"],
        ["CSV", "Comma-Separated Values"],
        ["CTI", "Cyber Threat Intelligence"],
        ["CVE", "Common Vulnerabilities and Exposures"],
        ["DL", "Deep Learning"],
        ["DoS / DDoS", "Denial of Service / Distributed Denial of Service"],
        ["EDR", "Endpoint Detection and Response"],
        ["EER", "Equal Error Rate"],
        ["FNR / FPR", "False Negative Rate / False Positive Rate"],
        ["GenAI", "Generative Artificial Intelligence"],
        ["GPU", "Graphics Processing Unit"],
        ["HF", "Hugging Face"],
        ["HITL", "Human-in-the-Loop"],
        ["HTTP", "Hypertext Transfer Protocol"],
        ["IDS", "Intrusion Detection System"],
        ["IOC", "Indicator of Compromise"],
        ["IPv4", "Internet Protocol Version 4"],
        ["JNDI", "Java Naming and Directory Interface"],
        ["JSON", "JavaScript Object Notation"],
        ["KEV", "Known Exploited Vulnerabilities"],
        ["LDAP", "Lightweight Directory Access Protocol"],
        ["LIME", "Local Interpretable Model-agnostic Explanations"],
        ["LLM", "Large Language Model"],
        ["ML", "Machine Learning"],
        ["MRR", "Mean Reciprocal Rank"],
        ["MTTD / MTTR", "Mean Time to Detect / Mean Time to Respond"],
        ["NER", "Named Entity Recognition"],
        ["NIST", "National Institute of Standards and Technology"],
        ["NLP", "Natural Language Processing"],
        ["NPV / PPV", "Negative Predictive Value / Positive Predictive Value"],
        ["OFAT", "One-Factor-at-a-Time"],
        ["RAG", "Retrieval-Augmented Generation"],
        ["RAM", "Random Access Memory"],
        ["REST", "Representational State Transfer"],
        ["RF", "Random Forest"],
        ["RMI", "Remote Method Invocation"],
        ["ROC", "Receiver Operating Characteristic"],
        ["RoPE", "Rotary Positional Embedding"],
        ["SE", "Standard Error"],
        ["SHA-256", "Secure Hash Algorithm 256-bit"],
        ["SHAP", "SHapley Additive exPlanations"],
        ["SIEM", "Security Information and Event Management"],
        ["SOAR", "Security Orchestration, Automation, and Response"],
        ["SOC", "Security Operations Center"],
        ["SSH / SSO", "Secure Shell / Single Sign-On"],
        ["STIX", "Structured Threat Information Expression"],
        ["TAXII", "Trusted Automated Exchange of Intelligence Information"],
        ["TCP", "Transmission Control Protocol"],
        ["TF-IDF", "Term Frequency–Inverse Document Frequency"],
        ["TTL", "Time to Live"],
        ["UNSW-NB15", "University of New South Wales Network-Based 2015 Intrusion Dataset"],
        ["URL", "Uniform Resource Locator"],
        ["WAF", "Web Application Firewall"],
        ["XAI", "Explainable Artificial Intelligence"],
        ["YAML", "YAML Ain't Markup Language"],
    ]
    _add_clean_grid_table(
        doc,
        headers=["Abbreviation", "Full Form"],
        rows=rows,
        col_widths=[1.65, 4.85],
        col_aligns=[WD_ALIGN_PARAGRAPH.LEFT, WD_ALIGN_PARAGRAPH.LEFT],
        bold_col0=True,
    )


def build_abstract(doc: Document) -> None:
    """Section 6 (Page 8 style): ABSTRACT:"""
    _add_page_heading(doc, "ABSTRACT:", page_break=True)

    paragraphs = [
        (
            "The rapid expansion of cloud-native infrastructure, distributed microservices, and hybrid enterprise "
            "networks has intensified both the frequency and multi-stage complexity of modern cyber threats. "
            "Conventional Security Operations Center (SOC) workflows rely heavily on static SIEM signature rules, "
            "manual cross-console log inspection, and disconnected threat intelligence lookups, creating severe alert "
            "fatigue and high Mean Time to Detect (MTTD). Conversely, deploying isolated black-box machine learning "
            "classifiers yields opaque anomaly scores devoid of semantic context, while prompting ungrounded Large "
            "Language Models (LLMs) with raw security telemetry risks fabricated event citations and unsafe "
            "autonomous containment recommendations. This thesis presents CyberFluxAI: A GenAI-Powered System for "
            "Rapid and Explainable Cybersecurity Incident Response, unifying high-recall machine learning detection, "
            "Explainable AI (XAI), cybersecurity-adapted Transformer retrieval, grounded reasoning, and policy-governed "
            "Human-in-the-Loop (HITL) control inside a reproducible, workstation-ready Python architecture."
        ),
        (
            "The proposed mathematical and software pipeline integrates schema-validated multi-format LogNormalizer "
            "ingestion, a dual-mode Random Forest threat detector combining 120 trees trained on 40 UNSW-NB15 NetFlow "
            "attributes with 160 behavioral trees over 10 engineered host-telemetry features, vectorized baseline-marginal "
            "XAI attributions, and 30-minute temporal EventCorrelator bundling. Flagged unstructured security logs pass "
            "through cisco-ai/SecureBERT2.0-NER alongside deterministic regex extractors to capture CVEs, IPv4 addresses, "
            "malicious URLs, hashes, and offensive tool names. Two-stage Retrieval-Augmented Generation (RAG) pairs "
            "SecureBERT2.0-biencoder candidate retrieval (top-15) with SecureBERT2.0-cross_encoder reranking (top-5) "
            "over MITRE ATT&CK, NIST SP 800-61, CISA KEV, and Sigma playbooks, backed by offline TF-IDF/Jaccard resilience. "
            "IncidentReasoningEngine synthesizes structured reports via Foundation-Sec-8B-Instruct or a deterministic "
            "Grounded Evidence Synthesizer, enforced by programmatic citation verification, declarative YAML policy "
            "guardrails, explicit analyst HITL sign-off, and an append-only SHA-256 hash-chained SQLite audit ledger."
        ),
        (
            "Empirical evaluation on 35,069 independent held-out UNSW-NB15 test flows (stratified 80/20 split from "
            "175,341 flows, trained in 7.21 s on CPU) achieves 95.01% classification accuracy, 93.58% precision, "
            "99.50% attack recall (capturing 23,750 of 23,869 attack sessions), 96.45% F1-score, 0.9936 ROC-AUC "
            "(Hanley-McNeil 95% CI: [0.9929, 0.9943]), 0.9969 Average Precision, and 0.0469 Equal Error Rate, peaking at "
            "96.91% F1-score under threshold calibration (τ = 0.65). Stress-testing confirms strong operational resilience "
            "with 91.7% ROC-AUC retention under 40% missing telemetry features (+0.1067 AUC over Logistic Regression) and "
            "99.3% retention under coarse byte/rate quantization (step 1,000). Furthermore, two-stage SecureBERT 2.0 RAG "
            "attains 1.0000 Recall@3 and MRR@5, multi-stage enterprise triage achieves 100% programmatic citation "
            "faithfulness across correlated Critical incidents, and all 10 automated pytest checks verify deterministic "
            "policy blocking, HITL execution, and SQLite SHA-256 tamper detection."
        ),
    ]

    for idx, text in enumerate(paragraphs):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        p.paragraph_format.first_line_indent = Inches(0.35 if idx > 0 else 0.0)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(8)
        p.paragraph_format.line_spacing = 1.35
        r = p.add_run(text)
        r.font.name = "Times New Roman"
        r.font.size = Pt(11.5)
        r.font.color.rgb = BLACK


def main() -> None:
    doc = Document()
    for sec in doc.sections:
        sec.top_margin = Inches(1.0)
        sec.bottom_margin = Inches(1.0)
        sec.left_margin = Inches(1.0)
        sec.right_margin = Inches(1.0)

    build_table_of_contents(doc)
    build_list_of_figures(doc)
    build_list_of_tables(doc)
    build_nomenclature(doc)
    build_abbreviation(doc)
    build_abstract(doc)

    doc.save(str(OUT_PATH))
    words = sum(len(p.text.split()) for p in doc.paragraphs) + sum(
        len(c.text.split()) for t in doc.tables for r in t.rows for c in r.cells
    )
    print(f"Saved: {OUT_PATH}")
    print(f"Tables: {len(doc.tables)}, Paragraphs: {len(doc.paragraphs)}, Total words: {words}")


if __name__ == "__main__":
    main()
