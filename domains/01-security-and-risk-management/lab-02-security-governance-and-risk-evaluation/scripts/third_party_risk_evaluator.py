#!/usr/bin/env python3
"""
Third-Party Risk Evaluation Tool
Assesses vendor risk based on multiple security metrics
"""

import csv
import json
from datetime import datetime

class ThirdPartyRiskEvaluator:
    def __init__(self):
        self.risk_weights = {
            'security_rating': 0.30,
            'compliance_score': 0.25,
            'incident_history': 0.20,
            'data_access_level': 0.15,
            'contract_value': 0.10
        }
        
        self.access_level_scores = {
            'Low': 1,
            'Medium': 2,
            'High': 3
        }
    
    def calculate_risk_score(self, vendor_data):
        """Calculate comprehensive risk score for a vendor"""
        
        # Normalize security rating (0-10 scale, higher is better)
        security_score = float(vendor_data['security_rating']) / 10
        
        # Normalize compliance score (0-100 scale, higher is better)
        compliance_score = float(vendor_data['compliance_score']) / 100
        
        # Incident history (lower is better, normalize inversely)
        incident_count = int(vendor_data['incident_history'])
        incident_score = max(0, 1 - (incident_count * 0.2))
        
        # Data access level (convert to numeric risk)
        access_level = vendor_data['data_access_level']
        access_risk = self.access_level_scores.get(access_level, 2) / 3
        
        # Contract value (higher value = higher risk if compromised)
        contract_value = float(vendor_data['contract_value'])
        value_risk = min(1.0, contract_value / 1000000)  # Normalize to millions
        
        # Calculate weighted risk score
        risk_score = (
            (1 - security_score) * self.risk_weights['security_rating'] +
            (1 - compliance_score) * self.risk_weights['compliance_score'] +
            (1 - incident_score) * self.risk_weights['incident_history'] +
            access_risk * self.risk_weights['data_access_level'] +
            value_risk * self.risk_weights['contract_value']
        )
        
        return round(risk_score * 100, 2)  # Convert to percentage
    
    def categorize_risk(self, risk_score):
        """Categorize risk level based on score"""
        if risk_score <= 25:
            return "Low"
        elif risk_score <= 50:
            return "Medium"
        elif risk_score <= 75:
            return "High"
        else:
            return "Critical"
    
    def evaluate_vendors(self, csv_file):
        """Evaluate all vendors from CSV file"""
        results = []
        
        try:
            with open(csv_file, 'r') as file:
                reader = csv.DictReader(file)
                
                for row in reader:
                    risk_score = self.calculate_risk_score(row)
                    risk_category = self.categorize_risk(risk_score)
                    
                    vendor_assessment = {
                        'vendor_name': row['vendor_name'],
                        'risk_score': risk_score,
                        'risk_category': risk_category,
                        'security_rating': float(row['security_rating']),
                        'compliance_score': int(row['compliance_score']),
                        'incident_history': int(row['incident_history']),
                        'data_access_level': row['data_access_level'],
                        'contract_value': float(row['contract_value'])
                    }
                    
                    results.append(vendor_assessment)
            
            # Sort by risk score (highest first)
            results.sort(key=lambda x: x['risk_score'], reverse=True)
            return results
            
        except FileNotFoundError:
            print(f"Error: File {csv_file} not found")
            return []
        except Exception as e:
            print(f"Error processing file: {e}")
            return []
    
    def generate_report(self, results, output_file):
        """Generate detailed risk assessment report"""
        
        report_data = {
            'assessment_date': datetime.now().isoformat(),
            'total_vendors': len(results),
            'risk_summary': {
                'Critical': len([v for v in results if v['risk_category'] == 'Critical']),
                'High': len([v for v in results if v['risk_category'] == 'High']),
                'Medium': len([v for v in results if v['risk_category'] == 'Medium']),
                'Low': len([v for v in results if v['risk_category'] == 'Low'])
            },
            'vendor_assessments': results
        }
        
        try:
            with open(output_file, 'w') as file:
                json.dump(report_data, file, indent=2)
            print(f"Risk assessment report saved to: {output_file}")
            return True
        except Exception as e:
            print(f"Error saving report: {e}")
            return False

def main():
    """Main execution function"""
    print("Third-Party Risk Evaluation Tool")
    print("=" * 40)
    
    evaluator = ThirdPartyRiskEvaluator()
    
    # Evaluate vendors
    results = evaluator.evaluate_vendors('../data/third_party_vendors.csv')
    
    if not results:
        print("No vendor data to process")
        return
    
    # Display results
    print(f"\nRisk Assessment Results ({len(results)} vendors):")
    print("-" * 60)
    
    for vendor in results:
        print(f"Vendor: {vendor['vendor_name']}")
        print(f"  Risk Score: {vendor['risk_score']}%")
        print(f"  Risk Category: {vendor['risk_category']}")
        print(f"  Security Rating: {vendor['security_rating']}/10")
        print(f"  Compliance Score: {vendor['compliance_score']}%")
        print(f"  Incident History: {vendor['incident_history']} incidents")
        print(f"  Data Access Level: {vendor['data_access_level']}")
        print(f"  Contract Value: ${vendor['contract_value']:,.2f}")
        print()
    
    # Generate JSON report
    evaluator.generate_report(results, '../reports/third_party_risk_assessment.json')
    
    # Summary statistics
    risk_counts = {}
    for vendor in results:
        category = vendor['risk_category']
        risk_counts[category] = risk_counts.get(category, 0) + 1
    
    print("Risk Distribution Summary:")
    print("-" * 30)
    for category, count in risk_counts.items():
        percentage = (count / len(results)) * 100
        print(f"{category}: {count} vendors ({percentage:.1f}%)")

if __name__ == "__main__":
    main()
