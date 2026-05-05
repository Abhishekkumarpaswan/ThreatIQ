#!/usr/bin/env python3
"""
Neo4j Connection Tester & Seed Data Generator
Use this to verify Neo4j connection and visualize test data
"""

import os
from neo4j import GraphDatabase
from datetime import datetime
import json

def test_neo4j_connection():
    """Test Neo4j connection"""
    uri = os.getenv("NEO4J_URI", "neo4j://127.0.0.1:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD", "password")
    
    print(f"\n🔍 Testing Neo4j Connection...")
    print(f"{'=' * 60}")
    print(f"URI: {uri}")
    print(f"User: {user}")
    print(f"{'=' * 60}\n")
    
    driver = None
    try:
        driver = GraphDatabase.driver(uri, auth=(user, password))
        with driver.session() as session:
            result = session.run("RETURN 1")
            result.consume()
        print("✅ Connection successful!")
        return driver
    except Exception as e:
        print(f"❌ Connection failed: {e}")
        print("\n📋 Troubleshooting:")
        print("   1. Is Neo4j Desktop running?")
        print("   2. Is the 'events' instance showing ● RUNNING (green)?")
        print("   3. Check your password in Neo4j Desktop")
        print("   4. Set .env variables:")
        print("      export NEO4J_URI=neo4j://127.0.0.1:7687")
        print("      export NEO4J_USER=neo4j")
        print("      export NEO4J_PASSWORD=your_password")
        return None

def seed_test_data(driver):
    """Seed test threat data into Neo4j"""
    if not driver:
        print("❌ Cannot seed - no database connection")
        return
    
    print("\n📊 Seeding test data...")
    
    test_events = [
        {
            "user": "admin",
            "ip": "192.168.1.100",
            "threat_type": "brute_force",
            "risk_level": "High",
            "confidence": 0.85,
            "event_id": "evt-001",
            "timestamp": datetime.now().isoformat()
        },
        {
            "user": "john_supply",
            "ip": "203.0.113.45",
            "threat_type": "impossible_travel",
            "risk_level": "Critical",
            "confidence": 0.92,
            "event_id": "evt-002",
            "timestamp": datetime.now().isoformat()
        },
        {
            "user": "finance_user",
            "ip": "192.0.2.100",
            "threat_type": "data_exfiltration",
            "risk_level": "Critical",
            "confidence": 0.95,
            "event_id": "evt-003",
            "timestamp": datetime.now().isoformat()
        },
        {
            "user": "db_admin",
            "ip": "198.51.100.20",
            "threat_type": "privilege_escalation",
            "risk_level": "High",
            "confidence": 0.88,
            "event_id": "evt-004",
            "timestamp": datetime.now().isoformat()
        }
    ]
    
    try:
        with driver.session() as session:
            for event in test_events:
                session.run("""
                    MERGE (u:User {name: $user})
                    MERGE (ip:IP {address: $ip})
                    MERGE (evt:Event {id: $event_id, timestamp: $timestamp})
                    
                    SET evt.threat_type = $threat_type
                    SET evt.risk_level = $risk_level
                    SET evt.confidence = $confidence
                    
                    MERGE (u)-[:ACCESSED_FROM]->(ip)
                    MERGE (u)-[:PERFORMED]->(evt)
                    MERGE (ip)-[:INVOLVED_IN]->(evt)
                    MERGE (evt)-[:DETECTED_AS]->(a:Attack {type: $threat_type})
                """,
                user=event["user"],
                ip=event["ip"],
                event_id=event["event_id"],
                timestamp=event["timestamp"],
                threat_type=event["threat_type"],
                risk_level=event["risk_level"],
                confidence=event["confidence"]
                )
        
        print(f"✅ Seeded {len(test_events)} test events\n")
        return True
    
    except Exception as e:
        print(f"❌ Error seeding data: {e}")
        return False

def display_graph_stats(driver):
    """Display graph statistics"""
    if not driver:
        return
    
    print("📈 Graph Statistics:")
    print(f"{'=' * 60}")
    
    query_stats = {
        "Users": "MATCH (u:User) RETURN count(u)",
        "IPs": "MATCH (ip:IP) RETURN count(ip)",
        "Events": "MATCH (e:Event) RETURN count(e)",
        "Attacks": "MATCH (a:Attack) RETURN count(a)",
        "Relationships": "MATCH ()-[r]->() RETURN count(r)"
    }
    
    try:
        with driver.session() as session:
            for label, query in query_stats.items():
                result = session.run(query)
                count = result.single()[0]
                print(f"  {label}: {count}")
    except Exception as e:
        print(f"Error fetching stats: {e}")
    
    print(f"{'=' * 60}\n")

def show_sample_queries(driver):
    """Show sample visualization queries"""
    if not driver:
        return
    
    print("🔍 Sample Neo4j Queries (copy-paste into Neo4j Browser):\n")
    
    queries = {
        "View All Threats (WITH EDGES)": 
            "MATCH (u:User)-[r1:PERFORMED]->(evt:Event)-[r2:DETECTED_AS]->(a:Attack) RETURN u, r1, evt, r2, a LIMIT 50",
        
        "User Risk Profile":
            "MATCH (u:User)-[r:PERFORMED]->(evt:Event) WITH u, COUNT(evt) as threat_count RETURN u.name, threat_count ORDER BY threat_count DESC",
        
        "Attack Statistics":
            "MATCH (a:Attack) RETURN a.type, COUNT(*) as frequency ORDER BY frequency DESC",
        
        "IP Geographic Distribution (WITH EDGES)":
            "MATCH (u:User)-[r:ACCESSED_FROM]->(ip:IP) RETURN u, r, ip LIMIT 30"
    }
    
    for idx, (title, query) in enumerate(queries.items(), 1):
        print(f"{idx}. {title}")
        print(f"   {query}\n")

def main():
    print("\n🛡️  Cyber Threat Intelligence - Neo4j Connection Tester")
    print("=" * 60)
    
    # Test connection
    driver = test_neo4j_connection()
    
    if not driver:
        print("\n⏸️  Cannot proceed without Neo4j connection.")
        print("   Please fix the connection and try again.")
        return
    
    # Display stats
    display_graph_stats(driver)
    
    # Ask to seed data
    response = input("Would you like to seed test data? (y/n): ").strip().lower()
    if response == 'y':
        seed_test_data(driver)
        display_graph_stats(driver)
    
    # Show sample queries
    show_sample_queries(driver)
    
    print("Next steps:")
    print("  1. Open Neo4j Desktop")
    print("  2. Click 'Open' on your 'events' instance")
    print("  3. Copy-paste samples queries above")
    print("  4. Watch the graph visualization!\n")
    
    if driver:
        driver.close()

if __name__ == "__main__":
    main()
