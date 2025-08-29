import pandas as pd
import json
import re

def detect_pii(data_dict):
    """
    Check if the record contains PII based on the rules
    """
    has_standalone = False
    has_combinatorial = False
    
    # Check for standalone PII
    for key, value in data_dict.items():
        if not isinstance(value, str):
            continue
            
        # Phone number (10 digits)
        if re.search(r'^\d{10}$', value):
            has_standalone = True
            
        # Aadhar (12 digits)
        if re.search(r'^\d{12}$', value):
            has_standalone = True
            
        # Passport (letter followed by 7 digits)
        if re.search(r'^[A-Z]\d{7}$', value):
            has_standalone = True
            
        # UPI ID (contains @ with specific domains)
        if re.search(r'@(ybl|paytm|okaxis|ibl|upi)$', value.lower()):
            has_standalone = True
    
    # Check for combinatorial PII (need at least 2 of these together)
    combinatorial_count = 0
    combinatorial_fields = []
    
    for key, value in data_dict.items():
        if not isinstance(value, str):
            continue
            
        # Name (looks like a full name with spaces)
        if key in ['name'] and re.search(r'^[A-Z][a-z]+\s+[A-Z][a-z]+', value):
            combinatorial_count += 1
            combinatorial_fields.append('name')
            
        # Email
        if key == 'email' and '@' in value and '.' in value:
            combinatorial_count += 1
            combinatorial_fields.append('email')
            
        # Address (contains street, city, pin pattern)
        if key == 'address' and re.search(r'\d{6}', value):
            combinatorial_count += 1
            combinatorial_fields.append('address')
            
        # IP address
        if key == 'ip_address' and re.search(r'\d+\.\d+\.\d+\.\d+', value):
            combinatorial_count += 1
            combinatorial_fields.append('ip_address')
    
    has_combinatorial = combinatorial_count >= 2
    
    return has_standalone or has_combinatorial

def redact_pii(data_dict):
    """
    Redact PII values in the data
    """
    redacted_data = data_dict.copy()
    
    for key, value in redacted_data.items():
        if not isinstance(value, str):
            continue
            
        # Redact phone numbers
        if re.search(r'^\d{10}$', value):
            redacted_data[key] = value[:2] + 'X' * 6 + value[-2:]
            
        # Redact Aadhar numbers
        if re.search(r'^\d{12}$', value):
            redacted_data[key] = value[:4] + 'X' * 4 + value[-4:]
            
        # Redact passport numbers
        if re.search(r'^[A-Z]\d{7}$', value):
            redacted_data[key] = value[0] + 'X' * 6 + value[-1]
            
        # Redact UPI IDs
        if '@' in value and re.search(r'@(ybl|paytm|okaxis|ibl|upi)$', value.lower()):
            parts = value.split('@')
            if len(parts[0]) > 2:
                redacted_data[key] = parts[0][:2] + 'X' * (len(parts[0])-2) + '@' + parts[1]
            else:
                redacted_data[key] = 'X' * len(parts[0]) + '@' + parts[1]
                
        # Redact names (if they look like full names)
        if key in ['name'] and re.search(r'^[A-Z][a-z]+\s+[A-Z][a-z]+', value):
            names = value.split()
            redacted_names = []
            for name in names:
                if len(name) > 1:
                    redacted_names.append(name[0] + 'X' * (len(name)-1))
                else:
                    redacted_names.append('X')
            redacted_data[key] = ' '.join(redacted_names)
            
        # Redact emails
        if key == 'email' and '@' in value:
            parts = value.split('@')
            if len(parts[0]) > 2:
                redacted_data[key] = parts[0][:2] + 'X' * (len(parts[0])-2) + '@' + parts[1]
            else:
                redacted_data[key] = 'X' * len(parts[0]) + '@' + parts[1]
                
        # Redact addresses
        if key == 'address' and re.search(r'\d{6}', value):
            redacted_data[key] = '[REDACTED_ADDRESS]'
            
        # Redact IP addresses
        if key == 'ip_address' and re.search(r'\d+\.\d+\.\d+\.\d+', value):
            parts = value.split('.')
            redacted_data[key] = f"{parts[0]}.XXX.XXX.{parts[3]}"
    
    return redacted_data

def main():
    # Read the input CSV
    input_file = 'iscp_pii_dataset_-_Sheet1.csv'
    df = pd.read_csv(input_file)
    
    results = []
    
    for index, row in df.iterrows():
        record_id = row['record_id']
        data_json = row['data_json']
        
        try:
            # Parse the JSON data
            data_dict = json.loads(data_json.replace("'", '"'))
        except:
            data_dict = {}
        
        # Check if this record has PII
        has_pii = detect_pii(data_dict)
        
        # Redact PII if found
        if has_pii:
            redacted_dict = redact_pii(data_dict)
            redacted_json = json.dumps(redacted_dict)
        else:
            redacted_json = data_json
        
        results.append({
            'record_id': record_id,
            'redacted_data_json': redacted_json,
            'is_pii': has_pii
        })
    
    # Create output DataFrame
    output_df = pd.DataFrame(results)
    
    # Save to CSV
    output_file = 'redacted_output.csv'
    output_df.to_csv(output_file, index=False)
    print(f"Done! Output saved to {output_file}")
    
    # Show some stats
    pii_count = sum(1 for result in results if result['is_pii'])
    print(f"Found PII in {pii_count} out of {len(results)} records")

if __name__ == "__main__":
    main()