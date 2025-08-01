import streamlit as st
import requests

BACKEND_URL = "http://localhost:8000"

st.set_page_config(
    page_title="Digital Signature Vulnerability Scanner",
    layout="wide"
)

def main():
    st.title("Digital Signature Vulnerability Scanner")

    # Added description of detection capabilities
    st.markdown("""
    This scanner can detect the following cryptographic vulnerabilities:
    -  Weak hashing algorithms  
    -  Insecure key storage  
    -  Improper signature verification  
    -  Predictable nonces  
    -  Unverified public keys  
    -  Obsolete signature algorithms  
    -  Improper exception handling  
    -  Missing certificate validation before public key usage  
    """)

    st.markdown("""
    Upload one or more Java files, a ZIP file, or paste raw Java code to scan for cryptographic vulnerabilities.
    """)
    
    uploaded_files = st.file_uploader("Upload `.java` or `.zip` files", type=["java", "zip"], accept_multiple_files=True)
    raw_code = st.text_area("Or paste your Java code below")

    if st.button("Scan"):
        with st.spinner("Scanning..."):
            try:
                files = [("files", (f.name, f.getvalue(), "application/octet-stream")) for f in uploaded_files] if uploaded_files else []
                data = {"text": raw_code} if raw_code.strip() else {}
                
                response = requests.post(f"{BACKEND_URL}/scan", files=files, data=data)
                
                if response.status_code == 200:
                    results = response.json()
                    for result in results:
                        display_results(result)
                else:
                    st.error(f"Error: {response.status_code} - {response.json().get('detail', '')}")
            except Exception as e:
                st.error(f"Connection error: {str(e)}")

def display_results(result):
    st.subheader(f"Results for `{result['filename']}`")
    
    if result['total_vulnerabilities'] == 0:
        st.success("No vulnerabilities found.")
        return

    st.error(f" Found {result['total_vulnerabilities']} vulnerabilities.")

    for vuln in result['vulnerabilities']:
        with st.expander(f"{vuln['scanner']} - Line {vuln['line_number']}"):
            st.code(vuln['code'], language='java')
            st.markdown(f"**Description**: {vuln['description']}")
            st.markdown(f"**Recommendation**: {vuln['recommendation']}")

    st.subheader("Corrected Code")
    st.code(result['corrected_code'], language='java')
    st.download_button(
        label="Download Corrected File",
        data=result['corrected_code'],
        file_name=f"corrected_{result['filename']}",
        mime="text/java"
    )

if __name__ == "__main__":
    main()
