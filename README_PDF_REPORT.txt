PHISHGUARD FEATHER - PDF REPORT UPDATE

This complete project includes the PDF scan report feature.

The report button sends the current scan result to POST /api/scan-report.
Flask generates an A4 PDF with ReportLab and returns it as application/pdf.
The frontend downloads a .pdf file. The HTML references a versioned app.js
URL to avoid stale browser/CDN copies after deployment.

Deployment:
1. Replace the contents of your GitHub repository with the contents of this folder.
2. Commit and push to the main branch.
3. Wait for Render deployment to finish.
4. Hard refresh the website (Cmd+Shift+R), run a new scan, and click
   "Download PDF report".

Dependencies are listed in requirements.txt, including reportlab.
Keep your existing Render environment variables configured. Do not put API
keys in these source files.
