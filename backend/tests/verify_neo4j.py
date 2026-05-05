#!/usr/bin/env python3
"""
Neo4j Event Verification & Diagnostic Tool
Checks if events from injector are being stored in Neo4j
"""

from neo4j import GraphDatabase
import os
import sys

def main():
    uri = os.getenv("NEO4J_URI", "neo4j://127.0.0.1:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD", "password")
    
    print("\n" + "=" * 70)
    print("🔍 NEO4J EVENT VERIFICATION TOOL")
    print("=" * 70)
    print(f"Connection: {uri}")
    print(f"User: {user}\n")
    
    try:
        driver = GraphDatabase.driver(uri, auth=(user, password))
        
        with driver.session() as session:
            # Check node counts
            print("📈 Node Statistics:")
            print("-" * 70)
            
            result = session.run("MATCH (n) RETURN COUNT(n) as total")
            total_nodes = result.single()["total"]
            print(f"Total Nodes: {total_nodes}")
            
            if total_nodes == 0:
                print("\n❌ NO DATA FOUND!")
                print("\nDiagnostics:")
                print("1. Events are NOT being inserted into Neo4j")
                print("2. Check backend/kg.py logs for insert errors")
                print("3. Verify Neo4j is running (⚫ RUNNING in Desktop)")
                print("\n✅ Solution:")
                print("   a) Check that app.py is running")
                print("   b) Check that injector.py sends events successfully")
                print("   c) Look at app.py terminal for error messages")
                print("   d) Run: python test_neo4j.py --seed (to add test data)")
                
            else:
                print(f"✅ Found {total_nodes} nodes!\n")
                
                # Show breakdown
                print("Node Breakdown:")
                print("-" * 70)
                result = session.run("""
                    MATCH (n)
                    RETURN 
                        labels(n)[0] as node_type, 
                        COUNT(*) as count
                    ORDER BY count DESC
                """)
                for record in result:
                    print(f"  {record['node_type']:15} : {record['count']:5} nodes")
                
                # Show users
                print("\n👥 Users in Graph:")
                print("-" * 70)
                result = session.run("MATCH (u:User) RETURN u.name ORDER BY u.name")
                for record in result:
                    print(f"  - {record['u.name']}")
                
                # Show attacks
                print("\n⚔️  Attack Types:")
                print("-" * 70)
                result = session.run("""
                    MATCH (a:Attack)
                    RETURN DISTINCT a.type, COUNT(*) as count
                    ORDER BY count DESC
                """)
                for record in result:
                    print(f"  {record['a.type']:30} : {record['count']:5} events")
                
                # Show sample event
                print("\n📋 Sample Event Details:")
                print("-" * 70)
                result = session.run("""
                    MATCH (evt:Event) 
                    RETURN evt.id, evt.threat_type, evt.risk_level, evt.confidence
                    LIMIT 1
                """)
                record = result.single()
                if record:
                    evt = record
                    print(f"  ID           : {evt['evt.id']}")
                    print(f"  Threat Type  : {evt['evt.threat_type']}")
                    print(f"  Risk Level   : {evt['evt.risk_level']}")
                    print(f"  Confidence   : {evt['evt.confidence']}")
                
                # Show relationships
                print("\n🔗 Relationships:")
                print("-" * 70)
                result = session.run("""
                    MATCH ()-[r]->()
                    RETURN DISTINCT type(r) as rel_type, COUNT(*) as count
                    ORDER BY count DESC
                """)
                for record in result:
                    print(f"  {record['rel_type']:20} : {record['count']:5} relationships")
                
                print("\n✅ Data is successfully stored in Neo4j!")
                print("\n🎨 Try these queries in Neo4j Browser:")
                print("   1. MATCH (u:User)-[r:PERFORMED]->(evt:Event) RETURN u, r, evt LIMIT 30")
                print("   2. MATCH (u:User)-[r1:ACCESSED_FROM]->(ip:IP), " 
                      "(u)-[r2:PERFORMED]->(evt:Event), (evt)-[r3:DETECTED_AS]->(a:Attack) "
                      "RETURN u, r1, ip, r2, evt, r3, a LIMIT 50")
        
        driver.close()
        print("\n" + "=" * 70 + "\n")
        
    except Exception as e:
        print(f"\n❌ ERROR: {e}\n")
        print("Troubleshooting:")
        print("1. Is Neo4j Desktop running?")
        print("2. Is 'events' instance showing ⚫ RUNNING (green)?")
        print("3. Is the password correct in backend/.env?")
        print("\nTo fix:")
        print("  a) Open Neo4j Desktop")
        print("  b) Right-click 'events' → Copy Connection URI")
        print("  c) Extract password and update backend/.env")
        print("  d) Run this tool again")
        print("\n" + "=" * 70 + "\n")

if __name__ == "__main__":
    main()
