import json

def extract_threats(json_file_path, output_file_path):
    try:
        with open(json_file_path, 'r') as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"Error: {json_file_path} not found.")
        return

    # Dictionary to hold threats categorized by STRIDE type
    stride_categories = {
        "Spoofing": [],
        "Tampering": [],
        "Repudiation": [],
        "Information disclosure": [],
        "Denial of service": [],
        "Elevation of privilege": []
    }

    # Iterate through all diagrams in the file
    diagrams = data.get('detail', {}).get('diagrams', [])
    for diagram in diagrams:
        cells = diagram.get('cells', [])
        for cell in cells:
            cell_data = cell.get('data', {})
            component_name = cell_data.get('name', 'Unknown Component').replace('\n', ' ')
            threats = cell_data.get('threats', [])

            for threat in threats:
                t_type = threat.get('type')
                if t_type in stride_categories:
                    stride_categories[t_type].append({
                        "number": threat.get('number'),
                        "title": threat.get('title'),
                        "component": component_name,
                        "description": threat.get('description', '')
                    })

    # Generate the output text file
    with open(output_file_path, 'w') as out:
        for category, threats in stride_categories.items():
            if not threats:
                continue
                
            out.write(f"--- {category.upper()} ---\n\n")
            for t in threats:
                out.write(f"{t['number']}. {t['title']}\n")
                out.write(f"Component: {t['component']}\n")
                out.write(f"Type: {category}\n")
                out.write(f"Description:\n{t['description']}\n")
                out.write("-" * 20 + "\n")
            out.write("\n")

    print(f"Threat list successfully created: {output_file_path}")

if __name__ == "__main__":
    # Ensure 'auth.json' is in the same directory
    extract_threats('input_jsons/auth.json', 'threats_stride.txt')