from fpdf import FPDF

def create_agro_pdf():
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt="MSME Enterprise Registration Profile", ln=True, align='C')
    pdf.set_font("Arial", 'I', 11)
    pdf.cell(200, 8, txt="Category: Agro & Food Processing (Micro)", ln=True, align='C')
    pdf.ln(5)
    
    pdf.set_font("Arial", size=11)
    details = [
        "Business / Enterprise Name: Kisan Agro Food Processors",
        "Owner / Proprietor Name: Sunil Ramesh Patil",
        "Aadhaar Number: 9876-XXXX-4321 (Linked with Mobile)",
        "PAN Card: BTLPP9087K",
        "Enterprise Category: Rural Micro Enterprise (OBC)",
        "Principal Place of Business: Nashik, Maharashtra - 422003",
        "Sector of Activity: Agri-Tech & Food Processing",
        "Estimated Annual Turnover: 14 Lakhs",
        "Current Udyam Registration: Not Registered",
        "GST Status: Not Registered (Turnover below threshold)",
        "Immediate Financing Need: Seeking working capital loan of 4.5 Lakhs for cold-pressed oil machine under MUDRA scheme."
    ]
    for d in details:
        pdf.cell(200, 8, txt=d, ln=True)
    pdf.output("msme_sample_agro.pdf")
    print("Agro PDF created.")

def create_textile_pdf():
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", 'B', 16)
    pdf.cell(200, 10, txt="MSME Commercial Profile & Compliance Sheet", ln=True, align='C')
    pdf.set_font("Arial", 'I', 11)
    pdf.cell(200, 8, txt="Category: Manufacturing (Textiles & Handicrafts)", ln=True, align='C')
    pdf.ln(5)
    
    pdf.set_font("Arial", size=11)
    details = [
        "Business / Enterprise Name: Kashi Silk & Handloom Weaving Unit",
        "Owner / Proprietor Name: Anjali Devi Sharma",
        "Aadhaar Number: 4521-XXXX-8910",
        "PAN Card: ASDPK3421M",
        "Enterprise Category: Women Entrepreneur (Small Enterprise)",
        "Principal Place of Business: Varanasi, Uttar Pradesh - 221002",
        "Sector of Activity: Textiles & Apparel Manufacturing",
        "Estimated Annual Turnover: 48 Lakhs",
        "Current Udyam Registration: UDYAM-UP-01-0023411",
        "GSTIN: 09ASDPK3421M1Z5 (Active Regular Taxpayer)",
        "Immediate Financing Need: Seeking PMEGP capital subsidy of 15 Lakhs for modernization into solar-powered automated looms."
    ]
    for d in details:
        pdf.cell(200, 8, txt=d, ln=True)
    pdf.output("msme_sample_textile.pdf")
    print("Textile PDF created.")

def create_exam_pdf():
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", 'B', 15)
    pdf.cell(200, 10, txt="APEX INSTITUTE OF TECHNOLOGY & SCIENCE", ln=True, align='C')
    pdf.set_font("Arial", 'B', 12)
    pdf.cell(200, 8, txt="Department of Computer Science & Engineering", ln=True, align='C')
    pdf.cell(200, 8, txt="Third Year (Semester VI) - End-Term Examination Paper", ln=True, align='C')
    pdf.ln(6)
    
    pdf.set_font("Arial", size=10)
    pdf.cell(100, 6, txt="Subject Code: CS602 (Cloud Architecture)", ln=False)
    pdf.cell(100, 6, txt="Total Marks: 100 | Time: 3 Hours", ln=True, align='R')
    pdf.cell(100, 6, txt="Student Roll No: 21BCE1042", ln=False)
    pdf.cell(100, 6, txt="Semester: 6th Semester (B.Tech)", ln=True, align='R')
    pdf.ln(8)
    
    pdf.set_font("Arial", 'B', 11)
    pdf.cell(200, 7, txt="SECTION A: Answer All Questions (5 x 4 = 20 Marks)", ln=True)
    pdf.set_font("Arial", size=10)
    questions = [
        "1. Define the CAP theorem and explain why partition tolerance cannot be sacrificed in distributed systems.",
        "2. Explain the difference between horizontal and vertical scaling with cloud computing examples.",
        "3. Describe the lifecycle of a virtual machine instance in AWS EC2.",
        "4. Calculate page fault frequency given the memory reference string: 7, 0, 1, 2, 0, 3, 0, 4.",
        "5. Write short notes on Byzantine fault tolerance and consensus mechanisms."
    ]
    for q in questions:
        pdf.multi_cell(190, 6, txt=q)
        pdf.ln(2)
        
    pdf.output("invalid_college_exam_paper.pdf")
    print("Invalid exam paper created.")

if __name__ == "__main__":
    create_agro_pdf()
    create_textile_pdf()
    create_exam_pdf()
