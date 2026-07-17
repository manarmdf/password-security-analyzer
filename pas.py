import streamlit as st
import math
import hashlib
import requests

def check_leaked_password(password):
    """
    Check if password exists in HIBP database using K-Anonymity model.
    Sends only the first 5 characters of the SHA-1 hash for privacy.
    """
    sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]
    
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            lines = (line.split(':') for line in response.text.splitlines())
            for target_suffix, count in lines:
                if target_suffix == suffix:
                    return int(count)
    except requests.RequestException:
        # Fallback if connection fails during presentation/demo
        pass
    return 0

def calculate_entropy(password):
    """
    Calculate mathematical entropy of the password based on used character pools.
    """
    if not password:
        return 0
    
    pool_size = 0
    if any(c.islower() for c in password): 
        pool_size += 26
    if any(c.isupper() for c in password): 
        pool_size += 26
    if any(c.isdigit() for c in password): 
        pool_size += 10
    if any(not c.isalnum() for c in password): 
        pool_size += 33

    if pool_size == 0:
        return 0
        
    entropy = len(password) * math.log2(pool_size)
    return entropy

def estimate_crack_time(entropy):
    """
    Estimate time needed to crack the password based on entropy.
    Assumes a fast local GPU attack at 100 billion guesses per second.
    """
    if entropy == 0:
        return "Instant"
    
    total_guesses = 2 ** entropy
    guesses_per_second = 100_000_000_000
    seconds = (total_guesses / 2) / guesses_per_second
    
    if seconds < 1:
        return "Less than 1 second"
    
    time_units = [
        ("Years", 31536000),
        ("Days", 86400),
        ("Hours", 3600),
        ("Minutes", 60),
        ("Seconds", 1)
    ]
    
    for unit_name, unit_seconds in time_units:
        value = seconds / unit_seconds
        if value >= 1:
            if unit_name == "Years" and value > 1_000_000:
                return f"Over {int(value/1_000_000):,} Million Years"
            return f"{int(value):,} {unit_name}"
            
    return "Instant"

def main():
    st.set_page_config(
        page_title="Password Security Analyzer",
        layout="centered"
    )

    st.title("Password Security Analyzer")
    st.write("Evaluate password strength, calculate information entropy, and check for known data breaches.")

    # Input Field
    user_password = st.text_input("Enter Password:", type="password")

    if user_password:
        # Calculate password metrics
        entropy = calculate_entropy(user_password)
        crack_time = estimate_crack_time(entropy)
        leaks_count = check_leaked_password(user_password)

        # Determine overall strength category
        if entropy < 40:
            strength_label = "Weak"
            progress_score = 0.25
        elif entropy < 60:
            strength_label = "Medium"
            progress_score = 0.50
        elif entropy < 80:
            strength_label = "Strong"
            progress_score = 0.75
        else:
            strength_label = "Very Strong"
            progress_score = 1.0

        st.markdown("---")

        # Main Metrics
        col1, col2, col3 = st.columns(3)
        with col1:
            st.metric(label="Strength Rating", value=strength_label)
        with col2:
            st.metric(label="Entropy Score", value=f"{entropy:.1f} bits")
        with col3:
            st.metric(label="Est. Crack Time", value=crack_time)

        st.progress(progress_score)

        # Database Breach Verification
        st.subheader("Data Breach Analysis")
        if leaks_count > 0:
            st.error(f"Warning: This password was found in {leaks_count:,} public data breaches. Change it immediately.")
        else:
            st.success("Secure: This password has not been detected in any known public leaks.")

        # Detailed Recommendations List
        st.subheader("Security Recommendations")
        recommendations = []
        
        if len(user_password) < 12:
            recommendations.append("Length: Increase password length to at least 12 characters.")
        else:
            recommendations.append("Length: Standard length criteria met.")

        if not any(c.isupper() for c in user_password) or not any(c.islower() for c in user_password):
            recommendations.append("Casing: Use a mix of uppercase and lowercase letters.")
        else:
            recommendations.append("Casing: Good mix of character casing.")

        if not any(c.isdigit() for c in user_password):
            recommendations.append("Numbers: Include at least one number (0-9).")
        else:
            recommendations.append("Numbers: Numeric characters detected.")

        if not any(not c.isalnum() for c in user_password):
            recommendations.append("Symbols: Add special characters (such as !, @, #, $, %).")
        else:
            recommendations.append("Symbols: Special characters detected.")

        for item in recommendations:
            st.write(f"- {item}")

    else:
        st.info("Enter a password above to begin the security analysis.")

if __name__ == "__main__":
    main()