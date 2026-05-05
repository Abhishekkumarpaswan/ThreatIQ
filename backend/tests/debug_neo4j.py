#!/usr/bin/env python3
"""Debug Neo4j data persistence"""

from neo4j import GraphDatabase
import os
import sys

uri = os.getenv("NEO4J_URI", "neo4j://127.0.0.1:7687")
user = os.getenv("NEO4J_USER", "neo4j")
password = os.getenv("NEO4J_PASSWORD", "password")

print("🔍 NEO4J DATA PERSISTENCE DEBUG")
print("=" * 60)
print(f"URI: {uri}")
print(f"User: {user}")
print("=" * 60 + "\n")

try:
    driver = GraphDatabase.driver(uri, auth=(user, password))
    
    with driver.session() as session:
        # Check node count
        result = session.run("MATCH (n) RETURN COUNT(n) as total")
        record = result.single()
        total_nodes = record['total'] if record else 0
        
        print(f"📊 Total Nodes in Graph: {total_nodes}")
        
        if total_nodes == 0:
            print("\n⚠️  NO DATA FOUND IN NEO4J!")
            print("\nPossible causes:")
            print("1. Data not being inserted (backend issue)")
            print("2. Connection to wrong database")
            print("3. Transaction not committed")
            print("\n✅ Solution: Check backend logs for insert_event calls")
        else:
            print(f"\n✅ {total_nodes} nodes found!\n")
            
            # Show node types
            print("Node Types:")
            result = session.run("""
                MATCH (n)
                RETURN DISTINCT labels(n) as types, COUNT(*) as count
                ORDER BY count DESC
            """)
            for record in result:
                print(f"  {record['types']}: {record['count']}")
            
            # Show sample records
            print("\nSample User Nodes:")
            result = session.run("MATCH (u:User) RETURN u.name LIMIT 5")
            for record in result:
                print(f"  - {record['u.name']}")
            
            # Show sample queries
            print("\n🎨 Try these queries in Neo4j Desktop:")
            print("  1. MATCH (u:User)-[r:PERFORMED]->(evt:Event) RETURN u, r, evt LIMIT 30")
            print("  2. MATCH (n) RETURN COUNT(n)")
            print("  3. MATCH (a:Attack) RETURN a.type, COUNT(*)")
    
    driver.close()
    print("\n✅ Connection successful!")
    
except Exception as e:
    print(f"❌ Error: {e}\n")
    print("Troubleshooting Steps:")
    print("1. Open Neo4j Desktop")
    print("2. Make sure 'events' instance shows ● RUNNING (green)")
    print("3. Right-click instance → Copy Connection URI")
    print("4. Set in backend/.env:")
    print("   NEO4J_URI=neo4j://127.0.0.1:7687")
    print("   NEO4J_USER=neo4j")
    print("   NEO4J_PASSWORD=<your_password>")
    print("5. Run this script again")
