import os
import re
import binascii
import asyncio
import pyshark

from PyQt5.QtWidgets import (
    QWidget, QPushButton, QLabel, QFileDialog, QVBoxLayout,
    QTableWidget, QTableWidgetItem, QMessageBox, QAbstractItemView,
    QHBoxLayout
)
from PyQt5.QtGui import QDesktopServices
from PyQt5.QtCore import QUrl, Qt, QThread, pyqtSignal


class PacketWorker(QThread):
    file_extracted = pyqtSignal(str, str, str, str, str)
    done = pyqtSignal(int)
    error = pyqtSignal(str)

    def __init__(self, path):
        super().__init__()
        self.path = path

    def run(self):
        try:
            asyncio.set_event_loop(asyncio.new_event_loop())
            cap = pyshark.FileCapture(self.path, display_filter="http", keep_packets=False)

            os.makedirs("extracted_files", exist_ok=True)
            stream_map = {}

            for pkt in cap:
                try:
                    if not hasattr(pkt, 'http') or not hasattr(pkt, 'tcp'):
                        continue

                    stream_id = str(pkt.tcp.stream)
                    pkt_num = int(pkt.number)

                    if stream_id not in stream_map:
                        stream_map[stream_id] = {
                            "request_pkt": None,
                            "response_pkt": None,
                            "filename": None,
                            "content_type": None,
                            "data": ""
                        }

                    meta = stream_map[stream_id]

                    if hasattr(pkt.http, "request_method") and pkt.http.request_method == "GET":
                        meta["request_pkt"] = pkt_num
                        if hasattr(pkt.http, "request_uri"):
                            fname = os.path.basename(pkt.http.request_uri)
                            if fname:
                                meta["filename"] = fname

                    if hasattr(pkt.http, "response_code") and pkt.http.response_code == "200":
                        meta["response_pkt"] = pkt_num
                        if hasattr(pkt.http, "content_disposition"):
                            m = re.search(r'filename="?([^\";]+)', pkt.http.content_disposition)
                            if m:
                                meta["filename"] = m.group(1)
                        if hasattr(pkt.http, "content_type"):
                            meta["content_type"] = pkt.http.content_type

                    if hasattr(pkt.http, "file_data"):
                        meta["data"] += pkt.http.file_data.replace(":", "")

                except Exception:
                    continue

            cap.close()

            count = 0
            for stream_id, meta in stream_map.items():
                try:
                    if not meta["data"]:
                        continue

                    raw_data = binascii.unhexlify(meta["data"])
                    fname = meta["filename"]
                    ext = self._infer_extension(meta["content_type"])

                    if not fname:
                        fname = f"stream_{stream_id}{ext}"
                    elif not os.path.splitext(fname)[1]:
                        fname += ext

                    save_path = os.path.join("extracted_files", fname)
                    with open(save_path, "wb") as f:
                        f.write(raw_data)

                    # Accurate TCP stream packet range between GET and OK, with tcp.len > 0
                    start_pkt = meta["request_pkt"]
                    end_pkt = meta["response_pkt"]
                    tcp_data_pkts = []

                    if start_pkt and end_pkt:
                        stream_cap = pyshark.FileCapture(
                            self.path,
                            display_filter=f"tcp.stream eq {stream_id}",
                            keep_packets=False,
                            use_json=True
                        )

                        for pkt in stream_cap:
                            try:
                                pkt_num = int(pkt.number)
                                if start_pkt < pkt_num < end_pkt and hasattr(pkt.tcp, "len") and int(pkt.tcp.len) > 0:
                                    tcp_data_pkts.append(pkt_num)
                            except:
                                continue
                        stream_cap.close()

                        if tcp_data_pkts:
                            tcp_range_str = f"{tcp_data_pkts[0]}–{tcp_data_pkts[-1]}"
                        else:
                            tcp_range_str = "N/A"
                    else:
                        tcp_range_str = "N/A"

                    self.file_extracted.emit(
                        fname,
                        str(meta["request_pkt"]) if meta["request_pkt"] else "N/A",
                        str(meta["response_pkt"]) if meta["response_pkt"] else "N/A",
                        tcp_range_str,
                        save_path
                    )
                    count += 1

                except Exception:
                    continue

            self.done.emit(count)

        except Exception as e:
            self.error.emit(str(e))

    def _infer_extension(self, content_type):
        if not content_type:
            return ".bin"
        ct = content_type.lower()
        if "jpeg" in ct or "jpg" in ct: return ".jpg"
        elif "png" in ct: return ".png"
        elif "pdf" in ct: return ".pdf"
        elif "plain" in ct: return ".txt"
        elif "msword" in ct or "doc" in ct: return ".doc"
        elif "docx" in ct: return ".docx"
        elif "html" in ct: return ".html"
        elif "zip" in ct: return ".zip"
        elif "json" in ct: return ".json"
        return ".bin"


class PacketProcessorWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PacketFixer - Extracted Files Viewer")
        self.setFixedSize(1100, 600)
        layout = QVBoxLayout()

        layout.addWidget(QLabel("Upload a .pcap or .pcapng file:"))
        self.upload_btn = QPushButton("Select Packet File")
        self.upload_btn.clicked.connect(self.process_pcap)
        layout.addWidget(self.upload_btn)

        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels([
            "File Name", "Request Packet", "Response Packet", "TCP Stream Range", "Actions"
        ])
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        layout.addWidget(self.table)

        self.setLayout(layout)
        os.makedirs("temp_preview", exist_ok=True)

    def process_pcap(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open PCAP/PCAPNG", "", "PCAP files (*.pcap *.pcapng)"
        )
        if not path:
            return

        self.table.setRowCount(0)
        self.upload_btn.setEnabled(False)
        self.upload_btn.setText("Processing...")

        self.worker = PacketWorker(path)
        self.worker.file_extracted.connect(self.add_table_row)
        self.worker.done.connect(self.processing_done)
        self.worker.error.connect(self.show_error)
        self.worker.start()

    def add_table_row(self, fname, req_pkt, resp_pkt, stream_range, path):
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(fname))
        self.table.setItem(row, 1, QTableWidgetItem(req_pkt))
        self.table.setItem(row, 2, QTableWidgetItem(resp_pkt))
        self.table.setItem(row, 3, QTableWidgetItem(stream_range))

        preview_btn = QPushButton("Preview")
        preview_btn.setFixedWidth(80)
        preview_btn.clicked.connect(lambda: self.preview_file(path))

        download_btn = QPushButton("Download")
        download_btn.setFixedWidth(80)
        download_btn.clicked.connect(lambda: self.download_file(path))

        action_layout = QHBoxLayout()
        action_layout.setContentsMargins(0, 0, 0, 0)
        action_layout.addWidget(preview_btn)
        action_layout.addWidget(download_btn)

        action_widget = QWidget()
        action_widget.setLayout(action_layout)
        self.table.setCellWidget(row, 4, action_widget)

    def processing_done(self, count):
        self.upload_btn.setEnabled(True)
        self.upload_btn.setText("Select Packet File")
        if count == 0:
            QMessageBox.information(self, "No Files", "No HTTP-transferred files found.")
        else:
            QMessageBox.information(self, "Done", f"Extracted {count} file(s).")

    def show_error(self, msg):
        self.upload_btn.setEnabled(True)
        self.upload_btn.setText("Select Packet File")
        QMessageBox.critical(self, "Error", msg)

    def preview_file(self, path):
        try:
            temp_path = os.path.join("temp_preview", os.path.basename(path))
            with open(path, "rb") as src, open(temp_path, "wb") as dst:
                dst.write(src.read())
            QDesktopServices.openUrl(QUrl.fromLocalFile(temp_path))
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Cannot preview file:\n{e}")

    def download_file(self, path):
        try:
            QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.abspath(path)))
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Cannot open file:\n{e}")
