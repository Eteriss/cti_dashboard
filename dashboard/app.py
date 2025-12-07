import streamlit as st
import plotly.graph_objects as go
import sys

sys.path.append('..')

from api.virustotal import VirusTotalAPI
from api.abuseipdb import AbuseIpDbAPI
from api.shodan import ShodanAPI
from utils.artifact_detector import get_artifact_type

# Page configuration
st.set_page_config(
    page_title="Threat Intel Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Custom CSS for dark theme
st.markdown("""
    <style>
    .threat-high { color: #ff4444; font-weight: bold; }
    .threat-medium { color: #ffaa00; font-weight: bold; }
    .threat-low { color: #ffdd00; font-weight: bold; }
    .threat-clean { color: #44ff44; font-weight: bold; }
    .metric-card {
        background-color: #1e1e1e;
        padding: 20px;
        border-radius: 10px;
        border: 1px solid #333;
    }
    </style>
""", unsafe_allow_html=True)


def get_threat_color(level):
    colors = {
        'HIGH': '#ff4444',
        'MEDIUM': '#ffaa00',
        'LOW': '#ffdd00',
        'CLEAN': '#44ff44'
    }
    return colors.get(level, '#cccccc')


def create_detection_gauge(detection_ratio_str, threat_level):
    try:
        detected, total = map(int, detection_ratio_str.split('/'))
        percentage = (detected / total) * 100 if total > 0 else 0
    except:
        percentage = 0

    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=percentage,
        title={'text': "Detection Rate"},
        gauge={
            'axis': {'range': [None, 100]},
            'bar': {'color': get_threat_color(threat_level)},
            'steps': [
                {'range': [0, 25], 'color': "#2d2d2d"},
                {'range': [25, 50], 'color': "#1a1a1a"},
                {'range': [50, 75], 'color': "#0d0d0d"},
                {'range': [75, 100], 'color': "#000000"}
            ],
            'threshold': {
                'line': {'color': "white", 'width': 4},
                'thickness': 0.75,
                'value': percentage
            }
        }
    ))

    fig.update_layout(
        height=250,
        margin=dict(l=20, r=20, t=50, b=20),
        paper_bgcolor='rgba(0,0,0,0)',
        font={'color': 'white', 'family': 'Arial'}
    )

    return fig


def display_virustotal_results(vt_data):
    st.subheader("VirusTotal Analysis")

    if 'error' in vt_data:
        st.error(f"{vt_data['error']}")
        return

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Threat Level", vt_data.get('threat_level', 'N/A'))
    with col2:
        st.metric("Detection Ratio", vt_data.get('detection_ratio', 'N/A'))
    with col3:
        st.metric("Reputation", vt_data.get('reputation', 'N/A'))
    with col4:
        if 'country' in vt_data:
            st.metric("Country", vt_data.get('country', 'N/A'))

    # Gauge chart
    if 'detection_ratio' in vt_data:
        st.plotly_chart(
            create_detection_gauge(vt_data['detection_ratio'], vt_data.get('threat_level', 'CLEAN')),
            use_container_width=True
        )

    # Stats breakdown
    if 'stats' in vt_data:
        stats = vt_data['stats']
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            st.metric("Malicious", stats.get('malicious', 0), delta_color="inverse")
        with col2:
            st.metric("Suspicious", stats.get('suspicious', 0), delta_color="inverse")
        with col3:
            st.metric("Harmless", stats.get('harmless', 0))
        with col4:
            st.metric("Undetected", stats.get('undetected', 0))

    # Flagged engines
    if 'flagged_engines' in vt_data and vt_data['flagged_engines']:
        st.warning("⚠️ Flagged by Security Vendors:")
        for engine in vt_data['flagged_engines']:
            st.write(f"- **{engine['name']}**: {engine['result']}")


def display_abuseipdb_results(aipdb_data):
    """Display AbuseIPDB results"""
    st.subheader("📊 AbuseIPDB Analysis")

    if 'error' in aipdb_data:
        st.error(f"❌ {aipdb_data['error']}")
        return

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Threat Level", aipdb_data.get('threat_level', 'N/A'))
    with col2:
        score = aipdb_data.get('abuse_confidence_score', 0)
        st.metric("Abuse Score", f"{score}%", delta_color="inverse")
    with col3:
        st.metric("Total Reports", aipdb_data.get('total_reports', 0))
    with col4:
        st.metric("Distinct Reporters", aipdb_data.get('num_distinct_users', 0))

    # Additional info
    col1, col2 = st.columns(2)
    with col1:
        st.write(f"**ISP:** {aipdb_data.get('isp', 'Unknown')}")
        st.write(f"**Country:** {aipdb_data.get('country', 'Unknown')}")
    with col2:
        is_whitelisted = aipdb_data.get('is_whitelisted', False)
        st.write(f"**Whitelisted:** {'✅ Yes' if is_whitelisted else '❌ No'}")
        if aipdb_data.get('last_reported'):
            st.write(f"**Last Reported:** {aipdb_data['last_reported']}")


def display_shodan_results(shodan_data):
    st.subheader("Shodan Analysis")

    if 'error' in shodan_data:
        st.error(f"{shodan_data['error']}")
        return

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Threat Level", shodan_data.get('threat_level', 'N/A'))
    with col2:
        st.metric("Open Ports", shodan_data.get('num_open_ports', 0))
    with col3:
        st.metric("Services", shodan_data.get('num_services', 0))
    with col4:
        vuln_count = shodan_data.get('num_vulnerabilities', 0)
        st.metric("Vulnerabilities", vuln_count, delta_color="inverse")

    # Location info
    col1, col2 = st.columns(2)
    with col1:
        st.write(f"**Organization:** {shodan_data.get('organization', 'Unknown')}")
        st.write(f"**ISP:** {shodan_data.get('isp', 'Unknown')}")
    with col2:
        location = f"{shodan_data.get('city', 'Unknown')}, {shodan_data.get('country', 'Unknown')}"
        st.write(f"**Location:** {location}")
        st.write(f"**ASN:** {shodan_data.get('asn', 'Unknown')}")

    # Open ports and services
    if shodan_data.get('services'):
        st.write("**Open Services:**")
        for service in shodan_data['services'][:10]:  # Show first 10
            port = service.get('port')
            product = service.get('product', 'Unknown')
            version = service.get('version', '')
            st.write(f"- Port **{port}**: {product} {version}")

    # Vulnerabilities
    if shodan_data.get('vulnerabilities'):
        st.warning("⚠️ Known Vulnerabilities (CVEs):")
        for vuln in shodan_data['vulnerabilities'][:10]:  # Show first 10
            st.write(f"- {vuln}")

    # Hostnames
    if shodan_data.get('hostnames'):
        st.write(f"**Hostnames:** {', '.join(shodan_data['hostnames'][:5])}")


def analyze_indicator(indicator, artifact_type):
    results = {}

    with st.spinner('Querying VirusTotal...'):
        try:
            vt = VirusTotalAPI()
            if artifact_type == 'ip':
                results['virustotal'] = vt.get_ip_info(indicator)
            elif artifact_type == 'domain':
                results['virustotal'] = vt.get_domain_info(indicator)
            elif artifact_type == 'url':
                results['virustotal'] = vt.get_url_info(indicator)
            elif artifact_type == 'hash':
                results['virustotal'] = vt.get_file_info(indicator)
        except Exception as e:
            results['virustotal'] = {'error': str(e)}

    if artifact_type in ['ip', 'domain', 'url']:
        with st.spinner('Querying AbuseIPDB...'):
            try:
                aipdb = AbuseIpDbAPI()
                if artifact_type == 'ip':
                    results['abuseipdb'] = aipdb.check_ip(indicator)
                elif artifact_type == 'domain':
                    results['abuseipdb'] = aipdb.check_domain(indicator)
                elif artifact_type == 'url':
                    results['abuseipdb'] = aipdb.check_ip(indicator)
            except Exception as e:
                results['abuseipdb'] = {'error': str(e)}

    if artifact_type == 'ip':
        with st.spinner('Querying Shodan...'):
            try:
                shodan_api = ShodanAPI()
                results['shodan'] = shodan_api.get_ip_info(indicator)
            except Exception as e:
                results['shodan'] = {'error': str(e)}

    return results


# Main Dashboard
def main():
    st.title("🛡️ Live Cyber Threat Intelligence Dashboard")
    st.markdown("---")

    col1, col2 = st.columns([3, 1])
    with col1:
        indicator = st.text_input(
            "Enter Indicator of Compromise (IoC)",
            placeholder="IP address, domain, URL, or file hash"
        )
    with col2:
        st.markdown('<div style="margin-top: 28px;"></div>', unsafe_allow_html=True)
        analyze_button = st.button("Analyze", type="primary", use_container_width=True)

    # analyze when button clicked
    if analyze_button and indicator:
        # detect artifact type
        artifact_type = get_artifact_type(indicator.strip())

        if not artifact_type:
            st.error("Invalid indicator format. Please enter a valid IP, domain, URL, or hash.")
            return

        st.success(f"Detected type: **{artifact_type.upper()}**")

        results = analyze_indicator(indicator.strip(), artifact_type)

        tabs = st.tabs(["VirusTotal", "AbuseIPDB", "Shodan"])

        with tabs[0]:
            if 'virustotal' in results:
                display_virustotal_results(results['virustotal'])

        with tabs[1]:
            if 'abuseipdb' in results:
                display_abuseipdb_results(results['abuseipdb'])
            else:
                st.info("ℹ️ AbuseIPDB only supports IP addresses, domains, and URLs")

        with tabs[2]:
            if 'shodan' in results:
                display_shodan_results(results['shodan'])
            else:
                st.info("ℹ️ Shodan only supports IP addresses")


if __name__ == "__main__":
    main()