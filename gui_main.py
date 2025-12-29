import tkinter as tk
from tkinter import filedialog, messagebox
from scanner import scan_folder


class ScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("VirusTotal Folder Scanner")

        self.folder_path = tk.StringVar()

        top_frame = tk.Frame(root)
        top_frame.pack(padx=10, pady=10, fill="x")

        tk.Label(top_frame, text="Folder to scan:").pack(side="left")

        self.entry_folder = tk.Entry(top_frame, textvariable=self.folder_path, width=50)
        self.entry_folder.pack(side="left", padx=5)

        btn_browse = tk.Button(top_frame, text="Browse", command=self.browse_folder)
        btn_browse.pack(side="left")

        btn_scan = tk.Button(root, text="Start Scan", command=self.start_scan)
        btn_scan.pack(pady=5)

        bottom_frame = tk.Frame(root)
        bottom_frame.pack(padx=10, pady=10, fill="both", expand=True)

        tk.Label(bottom_frame, text="Scan Results:").pack(anchor="w")

        self.text_results = tk.Text(bottom_frame, height=20)
        self.text_results.pack(fill="both", expand=True)

    def browse_folder(self):
        folder = filedialog.askdirectory()
        if folder:
            self.folder_path.set(folder)

    def start_scan(self):
        folder = self.folder_path.get().strip()
        if not folder:
            messagebox.showwarning("Error", "Please select a folder first.")
            return

        self.text_results.delete("1.0", "end")
        self.text_results.insert("end", f"Scanning folder:\n{folder}\n\n")

        try:
            results = scan_folder(folder)
        except Exception as e:
            messagebox.showerror("Error", f"An error occurred:\n{e}")
            return

        if not results:
            self.text_results.insert("end", "No files found.\n")
            return

        for item in results:
            path = item["path"]
            summary = item["summary"]
            self.text_results.insert("end", f"File: {path}\n")
            self.text_results.insert("end", f"Result: {summary}\n")
            self.text_results.insert("end", "-" * 60 + "\n")

        messagebox.showinfo("Done", "Scan completed.")


def main():
    root = tk.Tk()
    app = ScannerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
